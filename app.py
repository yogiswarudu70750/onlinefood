"""
VoltBite — Next-Gen Online Food Delivery Platform
Single-file Flask Backend with Amazon DynamoDB, Amazon SNS, IAM Instance Profile support,
and a persistent Local Demo Mode backed by instance/demo_data.json.

Security note:
  - Never hardcode AWS access keys or secret keys.
  - Uses Boto3's default credential provider chain (EC2 IAM Instance Profile in production).
  - Environment variables are used strictly for non-secret configuration.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Optional .env support for non-secret configuration
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# Optional Boto3 import with clear error handling
try:
    import boto3
    from boto3.dynamodb.conditions import Key
    from botocore.exceptions import (
        BotoCoreError,
        ClientError,
        EndpointConnectionError,
        NoCredentialsError,
    )

    BOTO3_AVAILABLE = True
except ImportError:  # pragma: no cover
    BOTO3_AVAILABLE = False
    boto3 = None
    Key = None
    BotoCoreError = ClientError = EndpointConnectionError = NoCredentialsError = Exception

# ---------------------------------------------------------------------------
# Logging & Paths
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("voltbite")

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_DB_PATH = INSTANCE_DIR / "demo_data.json"
SECRET_KEY_PATH = INSTANCE_DIR / ".secret_key"

# ---------------------------------------------------------------------------
# Non-secret Configuration from Environment Variables
# ---------------------------------------------------------------------------
AWS_REGION = os.getenv("AWS_REGION", "us-east-1").strip() or "us-east-1"
REQUESTED_MODE = os.getenv("APP_MODE", "auto").strip().lower()
SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()

TABLE_NAMES = {
    "users": os.getenv("DYNAMODB_USERS_TABLE", "VoltBiteUsers").strip(),
    "restaurants": os.getenv("DYNAMODB_RESTAURANTS_TABLE", "VoltBiteRestaurants").strip(),
    "menu_items": os.getenv("DYNAMODB_MENU_ITEMS_TABLE", "VoltBiteMenuItems").strip(),
    "orders": os.getenv("DYNAMODB_ORDERS_TABLE", "VoltBiteOrders").strip(),
    "notifications": os.getenv("DYNAMODB_NOTIFICATIONS_TABLE", "VoltBiteNotifications").strip(),
}

PROMO_CODES: dict[str, dict[str, Any]] = {
    "VOLT20": {
        "code": "VOLT20",
        "type": "percent",
        "value": 20,
        "min_order": 15.0,
        "max_discount": 12.0,
        "description": "20% off orders over $15 (up to $12)",
    },
    "FREEDEL": {
        "code": "FREEDEL",
        "type": "free_delivery",
        "value": 0,
        "min_order": 12.0,
        "max_discount": 10.0,
        "description": "Free delivery on orders over $12",
    },
    "FIRST50": {
        "code": "FIRST50",
        "type": "flat",
        "value": 5.0,
        "min_order": 18.0,
        "max_discount": 5.0,
        "description": "$5 off on orders of $18+",
    },
}

ORDER_STATUSES = [
    "PLACED",
    "CONFIRMED",
    "PREPARING",
    "READY_FOR_PICKUP",
    "PICKED_UP",
    "OUT_FOR_DELIVERY",
    "DELIVERED",
    "CANCELLED",
]

ROLE_TRANSITIONS: dict[str, dict[str, list[str]]] = {
    "restaurant": {
        "PLACED": ["CONFIRMED", "CANCELLED"],
        "CONFIRMED": ["PREPARING", "CANCELLED"],
        "PREPARING": ["READY_FOR_PICKUP"],
    },
    "rider": {
        "PICKED_UP": ["OUT_FOR_DELIVERY"],
        "OUT_FOR_DELIVERY": ["DELIVERED"],
    },
    "admin": {
        "PLACED": ["CONFIRMED", "PREPARING", "CANCELLED"],
        "CONFIRMED": ["PREPARING", "READY_FOR_PICKUP", "CANCELLED"],
        "PREPARING": ["READY_FOR_PICKUP", "CANCELLED"],
        "READY_FOR_PICKUP": ["PICKED_UP", "CANCELLED"],
        "PICKED_UP": ["OUT_FOR_DELIVERY", "CANCELLED"],
        "OUT_FOR_DELIVERY": ["DELIVERED", "CANCELLED"],
    },
}

VALID_ROLES = {"customer", "restaurant", "rider", "admin"}
TAX_RATE = 0.08
DEFAULT_RIDER_FEE_SHARE = 3.50


def _load_or_create_secret_key() -> str:
    env_key = os.getenv("SECRET_KEY", "").strip()
    if env_key and env_key != "replace-with-a-strong-random-secret-in-production":
        return env_key
    if SECRET_KEY_PATH.exists():
        stored = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    SECRET_KEY_PATH.write_text(generated, encoding="utf-8")
    return generated


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def iso_minutes_ago(minutes: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat().replace(
        "+00:00", "Z"
    )


def round_money(value: Any) -> float:
    return round(float(value or 0.0), 2)


def to_dynamodb_safe(obj: Any) -> Any:
    """Recursively convert Python floats into Decimals for DynamoDB."""
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, float):
        return Decimal(str(round(obj, 4)))
    if isinstance(obj, list):
        return [to_dynamodb_safe(v) for v in obj]
    if isinstance(obj, dict):
        return {k: to_dynamodb_safe(v) for k, v in obj.items() if v is not None}
    return obj


def from_dynamodb_safe(obj: Any) -> Any:
    """Recursively convert DynamoDB Decimals into JSON-serializable int/float."""
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    if isinstance(obj, list):
        return [from_dynamodb_safe(v) for v in obj]
    if isinstance(obj, dict):
        return {k: from_dynamodb_safe(v) for k, v in obj.items()}
    return obj


def sanitize_user(user: dict[str, Any] | None) -> dict[str, Any] | None:
    if not user:
        return None
    safe = dict(user)
    safe.pop("password_hash", None)
    return safe


def validate_email(email: str) -> bool:
    if not email or "@" not in email or "." not in email.split("@")[-1]:
        return False
    return 5 <= len(email) <= 120


def build_seed_data() -> dict[str, Any]:
    """Generate realistic domain-specific seed data for the VoltBite Food Delivery Platform."""
    demo_pw = generate_password_hash("Demo@123")

    users = [
        {
            "user_id": "usr-cust-001",
            "email": "customer@voltbite.io",
            "password_hash": demo_pw,
            "full_name": "Aarav Sharma",
            "phone": "+1-555-0142",
            "role": "customer",
            "restaurant_id": "",
            "addresses": [
                {
                    "id": "addr-1",
                    "label": "Home",
                    "line": "742 Evergreen Terrace, Apt 4B, Downtown",
                    "instructions": "Ring buzzer 4B and leave near lobby bench.",
                },
                {
                    "id": "addr-2",
                    "label": "Tech Studio",
                    "line": "210 Innovation Blvd, Floor 6, Midtown",
                    "instructions": "Hand to front reception desk.",
                },
            ],
            "is_available": True,
            "vehicle_type": "",
            "earnings": 0.0,
            "created_at": iso_minutes_ago(4320),
        },
        {
            "user_id": "usr-rest-001",
            "email": "kitchen@voltbite.io",
            "password_hash": demo_pw,
            "full_name": "Chef Maya Lin",
            "phone": "+1-555-0188",
            "role": "restaurant",
            "restaurant_id": "rest-saffron",
            "addresses": [],
            "is_available": True,
            "vehicle_type": "",
            "earnings": 0.0,
            "created_at": iso_minutes_ago(5000),
        },
        {
            "user_id": "usr-rider-001",
            "email": "rider@voltbite.io",
            "password_hash": demo_pw,
            "full_name": "Kabir Rao",
            "phone": "+1-555-0193",
            "role": "rider",
            "restaurant_id": "",
            "addresses": [],
            "is_available": True,
            "vehicle_type": "Electric Scooter",
            "earnings": 148.50,
            "created_at": iso_minutes_ago(3900),
        },
        {
            "user_id": "usr-rider-002",
            "email": "rider2@voltbite.io",
            "password_hash": demo_pw,
            "full_name": "Zoya Khan",
            "phone": "+1-555-0175",
            "role": "rider",
            "restaurant_id": "",
            "addresses": [],
            "is_available": True,
            "vehicle_type": "E-Bike",
            "earnings": 96.25,
            "created_at": iso_minutes_ago(3100),
        },
        {
            "user_id": "usr-admin-001",
            "email": "admin@voltbite.io",
            "password_hash": demo_pw,
            "full_name": "Elena Vance",
            "phone": "+1-555-0100",
            "role": "admin",
            "restaurant_id": "",
            "addresses": [],
            "is_available": True,
            "vehicle_type": "",
            "earnings": 0.0,
            "created_at": iso_minutes_ago(7200),
        },
    ]

    restaurants = [
        {
            "restaurant_id": "rest-saffron",
            "name": "Spice Saffron Kitchen",
            "cuisine": "Indian",
            "description": "Slow-simmered royal curries, charcoal tandoor classics, and aromatic saffron biryanis crafted fresh to order.",
            "address": "88 Spice Market Way, Midtown",
            "phone": "+1-555-0211",
            "rating": 4.9,
            "review_count": 342,
            "delivery_time_mins": 28,
            "delivery_fee": 2.99,
            "min_order": 12.0,
            "is_open": True,
            "image_url": "/static/images/rest-indian.jpg",
            "owner_id": "usr-rest-001",
            "tags": ["Bestseller", "Tandoor", "Halal"],
            "featured": True,
            "created_at": iso_minutes_ago(5000),
        },
        {
            "restaurant_id": "rest-napoli",
            "name": "Napoli Woodfire Lab",
            "cuisine": "Italian",
            "description": "72-hour fermented Neapolitan pizzas blistered at 900°F alongside handmade truffle pasta and creamy burrata.",
            "address": "142 Artisan Lane, Arts District",
            "phone": "+1-555-0224",
            "rating": 4.8,
            "review_count": 289,
            "delivery_time_mins": 24,
            "delivery_fee": 3.49,
            "min_order": 14.0,
            "is_open": True,
            "image_url": "/static/images/rest-italian.jpg",
            "owner_id": "usr-admin-001",
            "tags": ["Wood-Fired", "Artisan", "Veg Friendly"],
            "featured": True,
            "created_at": iso_minutes_ago(4800),
        },
        {
            "restaurant_id": "rest-kuro",
            "name": "Kuro Ramen & Sushi",
            "cuisine": "Asian",
            "description": "Rich 18-hour tonkotsu broths, hand-torched aburi sushi rolls, and crispy umami starters straight from the izakaya bar.",
            "address": "305 Lantern Plaza, Westside",
            "phone": "+1-555-0237",
            "rating": 4.7,
            "review_count": 216,
            "delivery_time_mins": 30,
            "delivery_fee": 2.49,
            "min_order": 15.0,
            "is_open": True,
            "image_url": "/static/images/rest-asian.jpg",
            "owner_id": "usr-admin-001",
            "tags": ["Ramen", "Fresh Sushi", "Late Night"],
            "featured": True,
            "created_at": iso_minutes_ago(4600),
        },
        {
            "restaurant_id": "rest-smash",
            "name": "Ember Smash Burgers",
            "cuisine": "Burgers",
            "description": "Crispy-edge prime smash burgers on toasted brioche, house comeback sauce, loaded truffle fries, and thick shakes.",
            "address": "19 Foundry Street, SoHo",
            "phone": "+1-555-0249",
            "rating": 4.6,
            "review_count": 418,
            "delivery_time_mins": 20,
            "delivery_fee": 1.99,
            "min_order": 10.0,
            "is_open": True,
            "image_url": "/static/images/rest-burger.jpg",
            "owner_id": "usr-admin-001",
            "tags": ["Fastest", "Smash Style", "Combo Deals"],
            "featured": True,
            "created_at": iso_minutes_ago(4400),
        },
        {
            "restaurant_id": "rest-verdant",
            "name": "Verdant Bowl Co.",
            "cuisine": "Healthy",
            "description": "Farm-to-bowl Mediterranean greens, grilled herb proteins, roasted ancient grains, and cold-pressed citrus dressings.",
            "address": "412 Greenway Ave, Harborfront",
            "phone": "+1-555-0263",
            "rating": 4.8,
            "review_count": 174,
            "delivery_time_mins": 22,
            "delivery_fee": 2.99,
            "min_order": 12.0,
            "is_open": True,
            "image_url": "/static/images/rest-healthy.jpg",
            "owner_id": "usr-admin-001",
            "tags": ["High Protein", "Gluten-Free", "Organic"],
            "featured": False,
            "created_at": iso_minutes_ago(4100),
        },
        {
            "restaurant_id": "rest-cocoa",
            "name": "Velvet Cocoa Patisserie",
            "cuisine": "Desserts",
            "description": "Small-batch Belgian lava cakes, pistachio tiramisu jars, artisan croissants, and ceremonial iced matcha lattes.",
            "address": "56 Patisserie Row, Old Quarter",
            "phone": "+1-555-0281",
            "rating": 4.9,
            "review_count": 265,
            "delivery_time_mins": 18,
            "delivery_fee": 1.99,
            "min_order": 8.0,
            "is_open": True,
            "image_url": "/static/images/rest-dessert.svg",
            "owner_id": "usr-admin-001",
            "tags": ["Sweet Tooth", "Matcha", "Artisan Bakery"],
            "featured": False,
            "created_at": iso_minutes_ago(3800),
        },
    ]

    menu_items = [
        # Spice Saffron Kitchen
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-1",
            "name": "Royal Butter Chicken",
            "description": "Char-grilled chicken thighs simmered in velvety tomato-cashew cream finished with smoked kasuri methi.",
            "category": "Mains",
            "price": 16.99,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 16,
            "calories": 640,
            "updated_at": iso_minutes_ago(2000),
        },
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-2",
            "name": "Hyderabadi Dum Biryani",
            "description": "Aged basmati rice sealed with saffron, caramelized shallots, mint, and slow-cooked spiced chicken. Served with raita.",
            "category": "Biryani",
            "price": 18.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 18,
            "calories": 720,
            "updated_at": iso_minutes_ago(2000),
        },
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-3",
            "name": "Paneer Tikka Masala",
            "description": "Tandoor-roasted cottage cheese cubes folded into a vibrant spiced onion-tomato masala gravy.",
            "category": "Mains",
            "price": 15.49,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 14,
            "calories": 580,
            "updated_at": iso_minutes_ago(2000),
        },
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-4",
            "name": "Smoked Dal Makhani",
            "description": "Whole black lentils slow-cooked overnight with cultured butter, ginger, and heirloom spices.",
            "category": "Mains",
            "price": 13.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 12,
            "calories": 490,
            "updated_at": iso_minutes_ago(2000),
        },
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-5",
            "name": "Garlic Truffle Naan",
            "description": "Fluffy clay-oven flatbread brushed with roasted garlic butter, flaky sea salt, and fresh cilantro.",
            "category": "Breads",
            "price": 4.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 6,
            "calories": 280,
            "updated_at": iso_minutes_ago(2000),
        },
        {
            "restaurant_id": "rest-saffron",
            "item_id": "itm-saf-6",
            "name": "Mango Cardamom Lassi",
            "description": "Thick Alphonso mango yogurt smoothie lightly scented with crushed green cardamom.",
            "category": "Drinks",
            "price": 5.49,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 3,
            "calories": 230,
            "updated_at": iso_minutes_ago(2000),
        },
        # Napoli Woodfire Lab
        {
            "restaurant_id": "rest-napoli",
            "item_id": "itm-nap-1",
            "name": "Burrata Margherita Pizza",
            "description": "San Marzano DOP tomato base, charred crust, sweet basil oil, and whole pugliese burrata finished after baking.",
            "category": "Woodfire Pizza",
            "price": 17.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 12,
            "calories": 690,
            "updated_at": iso_minutes_ago(1900),
        },
        {
            "restaurant_id": "rest-napoli",
            "item_id": "itm-nap-2",
            "name": "Hot Honey Pepperoni",
            "description": "Crispy cup-and-char pepperoni, smoked provolone, Calabrian chili hot honey drizzle.",
            "category": "Woodfire Pizza",
            "price": 19.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 13,
            "calories": 790,
            "updated_at": iso_minutes_ago(1900),
        },
        {
            "restaurant_id": "rest-napoli",
            "item_id": "itm-nap-3",
            "name": "Wild Mushroom Truffle Pasta",
            "description": "Fresh tagliatelle tossed with roasted cremini, black truffle butter, aged Parmigiano, and thyme.",
            "category": "Pasta",
            "price": 18.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 15,
            "calories": 620,
            "updated_at": iso_minutes_ago(1900),
        },
        {
            "restaurant_id": "rest-napoli",
            "item_id": "itm-nap-4",
            "name": "Crispy Garlic Rosemary Knots",
            "description": "Golden baked dough knots served warm with roasted garlic herb dip and marinara.",
            "category": "Starters",
            "price": 7.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 8,
            "calories": 380,
            "updated_at": iso_minutes_ago(1900),
        },
        {
            "restaurant_id": "rest-napoli",
            "item_id": "itm-nap-5",
            "name": "Blood Orange Spritz",
            "description": "Sparkling Sicilian blood orange soda with rosemary garnish and crushed ice.",
            "category": "Drinks",
            "price": 4.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 2,
            "calories": 120,
            "updated_at": iso_minutes_ago(1900),
        },
        # Kuro Ramen & Sushi
        {
            "restaurant_id": "rest-kuro",
            "item_id": "itm-kur-1",
            "name": "Black Garlic Tonkotsu Ramen",
            "description": "18-hour creamy pork broth, charred chashu, jammy ajitama egg, wood ear mushrooms, scallions, and mayu oil.",
            "category": "Ramen",
            "price": 17.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 14,
            "calories": 680,
            "updated_at": iso_minutes_ago(1800),
        },
        {
            "restaurant_id": "rest-kuro",
            "item_id": "itm-kur-2",
            "name": "Spicy Miso Vegan Ramen",
            "description": "Roasted sesame-chili miso broth, crispy tofu, sweet corn, bok choy, and bamboo shoots.",
            "category": "Ramen",
            "price": 15.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 12,
            "calories": 540,
            "updated_at": iso_minutes_ago(1800),
        },
        {
            "restaurant_id": "rest-kuro",
            "item_id": "itm-kur-3",
            "name": "Dragon Salmon Roll (8 pcs)",
            "description": "Tempura shrimp, cucumber, avocado, topped with flame-seared salmon and yuzu spicy mayo.",
            "category": "Sushi",
            "price": 16.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 11,
            "calories": 460,
            "updated_at": iso_minutes_ago(1800),
        },
        {
            "restaurant_id": "rest-kuro",
            "item_id": "itm-kur-4",
            "name": "Crispy Chicken Gyoza (6 pcs)",
            "description": "Pan-seared dumplings with savory ginger-garlic dipping soy sauce.",
            "category": "Starters",
            "price": 8.49,
            "is_veg": False,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 9,
            "calories": 350,
            "updated_at": iso_minutes_ago(1800),
        },
        {
            "restaurant_id": "rest-kuro",
            "item_id": "itm-kur-5",
            "name": "Yuzu Green Tea Cooler",
            "description": "Chilled Japanese sencha whisked with bright yuzu citrus puree.",
            "category": "Drinks",
            "price": 4.49,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 2,
            "calories": 95,
            "updated_at": iso_minutes_ago(1800),
        },
        # Ember Smash Burgers
        {
            "restaurant_id": "rest-smash",
            "item_id": "itm-smb-1",
            "name": "Double Ember Smashburger",
            "description": "Two lacy-edged beef patties, melted aged cheddar, caramelized onions, pickles, and signature Volt sauce.",
            "category": "Burgers",
            "price": 13.99,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 10,
            "calories": 760,
            "updated_at": iso_minutes_ago(1700),
        },
        {
            "restaurant_id": "rest-smash",
            "item_id": "itm-smb-2",
            "name": "Nashville Hot Crispy Chicken",
            "description": "Buttermilk fried chicken thigh dusted in cayenne spice, creamy slaw, bread-and-butter pickles on brioche.",
            "category": "Burgers",
            "price": 13.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 11,
            "calories": 720,
            "updated_at": iso_minutes_ago(1700),
        },
        {
            "restaurant_id": "rest-smash",
            "item_id": "itm-smb-3",
            "name": "Portobello Truffle Melt",
            "description": "Seared garlic portobello cap, Swiss cheese, crispy shallots, roasted garlic aioli.",
            "category": "Burgers",
            "price": 12.99,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 9,
            "calories": 540,
            "updated_at": iso_minutes_ago(1700),
        },
        {
            "restaurant_id": "rest-smash",
            "item_id": "itm-smb-4",
            "name": "Parmesan Truffle Fries",
            "description": "Double-fried golden shoestring potatoes tossed in white truffle oil, parsley, and grated parmesan.",
            "category": "Sides",
            "price": 6.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 6,
            "calories": 420,
            "updated_at": iso_minutes_ago(1700),
        },
        {
            "restaurant_id": "rest-smash",
            "item_id": "itm-smb-5",
            "name": "Salted Caramel Shake",
            "description": "Hand-spun vanilla bean custard blended with sea salt caramel swirl.",
            "category": "Drinks",
            "price": 6.49,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 4,
            "calories": 490,
            "updated_at": iso_minutes_ago(1700),
        },
        # Verdant Bowl Co.
        {
            "restaurant_id": "rest-verdant",
            "item_id": "itm-vrd-1",
            "name": "Mediterranean Harvest Bowl",
            "description": "Grilled lemon-herb chicken, warm quinoa, roasted chickpeas, avocado, whipped feta, and tahini drizzle.",
            "category": "Bowls",
            "price": 15.49,
            "is_veg": False,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 9,
            "calories": 540,
            "updated_at": iso_minutes_ago(1600),
        },
        {
            "restaurant_id": "rest-verdant",
            "item_id": "itm-vrd-2",
            "name": "Crispy Falafel Goddess Bowl",
            "description": "Herb falafel, pickled red onion, Persian cucumber, charred corn, hummus, and green herb dressing.",
            "category": "Bowls",
            "price": 13.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 8,
            "calories": 510,
            "updated_at": iso_minutes_ago(1600),
        },
        {
            "restaurant_id": "rest-verdant",
            "item_id": "itm-vrd-3",
            "name": "Charred Salmon Citrus Salad",
            "description": "Wild Atlantic salmon, baby arugula, blood orange segments, toasted almonds, champagne vinaigrette.",
            "category": "Salads",
            "price": 17.99,
            "is_veg": False,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 10,
            "calories": 470,
            "updated_at": iso_minutes_ago(1600),
        },
        {
            "restaurant_id": "rest-verdant",
            "item_id": "itm-vrd-4",
            "name": "Ginger Turmeric Glow Juice",
            "description": "Cold-pressed carrot, pineapple, fresh ginger root, turmeric, and black pepper.",
            "category": "Drinks",
            "price": 6.49,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 3,
            "calories": 140,
            "updated_at": iso_minutes_ago(1600),
        },
        # Velvet Cocoa Patisserie
        {
            "restaurant_id": "rest-cocoa",
            "item_id": "itm-coc-1",
            "name": "Warm Belgian Lava Cake",
            "description": "70% dark chocolate ganache core with crisp exterior, served with vanilla bean mascarpone cream.",
            "category": "Cakes",
            "price": 9.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 8,
            "calories": 480,
            "updated_at": iso_minutes_ago(1500),
        },
        {
            "restaurant_id": "rest-cocoa",
            "item_id": "itm-coc-2",
            "name": "Sicilian Pistachio Tiramisu",
            "description": "Espresso-soaked savoiardi layered with silky roasted pistachio mascarpone and crushed nuts.",
            "category": "Jars",
            "price": 8.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 4,
            "calories": 410,
            "updated_at": iso_minutes_ago(1500),
        },
        {
            "restaurant_id": "rest-cocoa",
            "item_id": "itm-coc-3",
            "name": "Mixed Berry Mille-Feuille",
            "description": "Caramelized puff pastry stacked with Madagascar vanilla diplomat cream and fresh seasonal berries.",
            "category": "Pastries",
            "price": 8.49,
            "is_veg": True,
            "is_bestseller": False,
            "is_available": True,
            "prep_time_mins": 5,
            "calories": 360,
            "updated_at": iso_minutes_ago(1500),
        },
        {
            "restaurant_id": "rest-cocoa",
            "item_id": "itm-coc-4",
            "name": "Iced Ceremonial Matcha Latte",
            "description": "First-harvest Uji matcha double-whisked over oat milk and pure cane nectar.",
            "category": "Drinks",
            "price": 5.99,
            "is_veg": True,
            "is_bestseller": True,
            "is_available": True,
            "prep_time_mins": 3,
            "calories": 150,
            "updated_at": iso_minutes_ago(1500),
        },
    ]

    orders = [
        {
            "order_id": "ord-1001",
            "order_number": "VB-1001",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-saffron",
            "restaurant_name": "Spice Saffron Kitchen",
            "rider_id": "",
            "rider_name": "",
            "items": [
                {"item_id": "itm-saf-1", "name": "Royal Butter Chicken", "price": 16.99, "quantity": 1},
                {"item_id": "itm-saf-5", "name": "Garlic Truffle Naan", "price": 4.99, "quantity": 2},
            ],
            "subtotal": 26.97,
            "delivery_fee": 2.99,
            "tax": 2.16,
            "discount": 5.39,
            "total": 26.73,
            "promo_code": "VOLT20",
            "payment_method": "UPI / Instant Pay",
            "delivery_address": "742 Evergreen Terrace, Apt 4B, Downtown",
            "notes": "Medium spice please, extra mint chutney.",
            "status": "PLACED",
            "rating": None,
            "review_text": "",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(4),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                }
            ],
            "created_at": iso_minutes_ago(4),
            "updated_at": iso_minutes_ago(4),
        },
        {
            "order_id": "ord-1002",
            "order_number": "VB-1002",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-saffron",
            "restaurant_name": "Spice Saffron Kitchen",
            "rider_id": "",
            "rider_name": "",
            "items": [
                {"item_id": "itm-saf-2", "name": "Hyderabadi Dum Biryani", "price": 18.49, "quantity": 1},
                {"item_id": "itm-saf-6", "name": "Mango Cardamom Lassi", "price": 5.49, "quantity": 1},
            ],
            "subtotal": 23.98,
            "delivery_fee": 2.99,
            "tax": 1.92,
            "discount": 0.0,
            "total": 28.89,
            "promo_code": "",
            "payment_method": "Credit Card",
            "delivery_address": "210 Innovation Blvd, Floor 6, Midtown",
            "notes": "Please include wooden cutlery.",
            "status": "READY_FOR_PICKUP",
            "rating": None,
            "review_text": "",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(26),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                },
                {
                    "status": "CONFIRMED",
                    "timestamp": iso_minutes_ago(24),
                    "actor_role": "restaurant",
                    "actor_name": "Chef Maya Lin",
                    "note": "Accepted by kitchen.",
                },
                {
                    "status": "PREPARING",
                    "timestamp": iso_minutes_ago(19),
                    "actor_role": "restaurant",
                    "actor_name": "Chef Maya Lin",
                    "note": "Cooking fresh on the tandoor.",
                },
                {
                    "status": "READY_FOR_PICKUP",
                    "timestamp": iso_minutes_ago(6),
                    "actor_role": "restaurant",
                    "actor_name": "Chef Maya Lin",
                    "note": "Sealed hot and waiting at dispatch counter.",
                },
            ],
            "created_at": iso_minutes_ago(26),
            "updated_at": iso_minutes_ago(6),
        },
        {
            "order_id": "ord-1003",
            "order_number": "VB-1003",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-napoli",
            "restaurant_name": "Napoli Woodfire Lab",
            "rider_id": "usr-rider-001",
            "rider_name": "Kabir Rao",
            "items": [
                {"item_id": "itm-nap-1", "name": "Burrata Margherita Pizza", "price": 17.99, "quantity": 1},
                {"item_id": "itm-nap-4", "name": "Crispy Garlic Rosemary Knots", "price": 7.99, "quantity": 1},
            ],
            "subtotal": 25.98,
            "delivery_fee": 0.0,
            "tax": 2.08,
            "discount": 3.49,
            "total": 28.06,
            "promo_code": "FREEDEL",
            "payment_method": "Apple Pay",
            "delivery_address": "742 Evergreen Terrace, Apt 4B, Downtown",
            "notes": "Keep pizza box flat!",
            "status": "OUT_FOR_DELIVERY",
            "rating": None,
            "review_text": "",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(32),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                },
                {
                    "status": "CONFIRMED",
                    "timestamp": iso_minutes_ago(30),
                    "actor_role": "admin",
                    "actor_name": "Elena Vance",
                    "note": "Confirmed by woodfire kitchen.",
                },
                {
                    "status": "PREPARING",
                    "timestamp": iso_minutes_ago(24),
                    "actor_role": "admin",
                    "actor_name": "Elena Vance",
                    "note": "Baking at 900°F.",
                },
                {
                    "status": "READY_FOR_PICKUP",
                    "timestamp": iso_minutes_ago(14),
                    "actor_role": "admin",
                    "actor_name": "Elena Vance",
                    "note": "Ready for rider pickup.",
                },
                {
                    "status": "PICKED_UP",
                    "timestamp": iso_minutes_ago(10),
                    "actor_role": "rider",
                    "actor_name": "Kabir Rao",
                    "note": "Picked up in insulated thermal bag.",
                },
                {
                    "status": "OUT_FOR_DELIVERY",
                    "timestamp": iso_minutes_ago(6),
                    "actor_role": "rider",
                    "actor_name": "Kabir Rao",
                    "note": "En route — ETA 5 mins.",
                },
            ],
            "created_at": iso_minutes_ago(32),
            "updated_at": iso_minutes_ago(6),
        },
        {
            "order_id": "ord-1004",
            "order_number": "VB-1004",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-kuro",
            "restaurant_name": "Kuro Ramen & Sushi",
            "rider_id": "usr-rider-001",
            "rider_name": "Kabir Rao",
            "items": [
                {"item_id": "itm-kur-1", "name": "Black Garlic Tonkotsu Ramen", "price": 17.49, "quantity": 1},
                {"item_id": "itm-kur-3", "name": "Dragon Salmon Roll (8 pcs)", "price": 16.49, "quantity": 1},
            ],
            "subtotal": 33.98,
            "delivery_fee": 2.49,
            "tax": 2.72,
            "discount": 0.0,
            "total": 39.19,
            "promo_code": "",
            "payment_method": "Credit Card",
            "delivery_address": "742 Evergreen Terrace, Apt 4B, Downtown",
            "notes": "Extra chili oil packets.",
            "status": "DELIVERED",
            "rating": 5,
            "review_text": "Broth arrived piping hot and the salmon roll was spotless!",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(180),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                },
                {
                    "status": "CONFIRMED",
                    "timestamp": iso_minutes_ago(176),
                    "actor_role": "restaurant",
                    "actor_name": "Kuro Ramen Kitchen",
                    "note": "Order accepted.",
                },
                {
                    "status": "PREPARING",
                    "timestamp": iso_minutes_ago(170),
                    "actor_role": "restaurant",
                    "actor_name": "Kuro Ramen Kitchen",
                    "note": "Broth and sushi roll in progress.",
                },
                {
                    "status": "READY_FOR_PICKUP",
                    "timestamp": iso_minutes_ago(155),
                    "actor_role": "restaurant",
                    "actor_name": "Kuro Ramen Kitchen",
                    "note": "Packed with spill-proof broth lid.",
                },
                {
                    "status": "PICKED_UP",
                    "timestamp": iso_minutes_ago(150),
                    "actor_role": "rider",
                    "actor_name": "Kabir Rao",
                    "note": "Picked up from Lantern Plaza.",
                },
                {
                    "status": "OUT_FOR_DELIVERY",
                    "timestamp": iso_minutes_ago(144),
                    "actor_role": "rider",
                    "actor_name": "Kabir Rao",
                    "note": "Heading to Downtown.",
                },
                {
                    "status": "DELIVERED",
                    "timestamp": iso_minutes_ago(135),
                    "actor_role": "rider",
                    "actor_name": "Kabir Rao",
                    "note": "Delivered at doorstep.",
                },
            ],
            "created_at": iso_minutes_ago(180),
            "updated_at": iso_minutes_ago(135),
        },
        {
            "order_id": "ord-1005",
            "order_number": "VB-1005",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-smash",
            "restaurant_name": "Ember Smash Burgers",
            "rider_id": "usr-rider-002",
            "rider_name": "Zoya Khan",
            "items": [
                {"item_id": "itm-smb-1", "name": "Double Ember Smashburger", "price": 13.99, "quantity": 2},
                {"item_id": "itm-smb-4", "name": "Parmesan Truffle Fries", "price": 6.99, "quantity": 1},
            ],
            "subtotal": 34.97,
            "delivery_fee": 1.99,
            "tax": 2.80,
            "discount": 5.0,
            "total": 34.76,
            "promo_code": "FIRST50",
            "payment_method": "UPI / Instant Pay",
            "delivery_address": "210 Innovation Blvd, Floor 6, Midtown",
            "notes": "",
            "status": "DELIVERED",
            "rating": 5,
            "review_text": "Super fast delivery and fries stayed crispy.",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(1440),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                },
                {
                    "status": "DELIVERED",
                    "timestamp": iso_minutes_ago(1412),
                    "actor_role": "rider",
                    "actor_name": "Zoya Khan",
                    "note": "Delivered to Midtown reception.",
                },
            ],
            "created_at": iso_minutes_ago(1440),
            "updated_at": iso_minutes_ago(1412),
        },
        {
            "order_id": "ord-1006",
            "order_number": "VB-1006",
            "customer_id": "usr-cust-001",
            "customer_name": "Aarav Sharma",
            "customer_phone": "+1-555-0142",
            "restaurant_id": "rest-saffron",
            "restaurant_name": "Spice Saffron Kitchen",
            "rider_id": "usr-rider-002",
            "rider_name": "Zoya Khan",
            "items": [
                {"item_id": "itm-saf-3", "name": "Paneer Tikka Masala", "price": 15.49, "quantity": 1},
                {"item_id": "itm-saf-4", "name": "Smoked Dal Makhani", "price": 13.99, "quantity": 1},
            ],
            "subtotal": 29.48,
            "delivery_fee": 2.99,
            "tax": 2.36,
            "discount": 0.0,
            "total": 34.83,
            "promo_code": "",
            "payment_method": "Credit Card",
            "delivery_address": "742 Evergreen Terrace, Apt 4B, Downtown",
            "notes": "",
            "status": "DELIVERED",
            "rating": 4,
            "review_text": "Rich creamy dal and generous portions.",
            "timeline": [
                {
                    "status": "PLACED",
                    "timestamp": iso_minutes_ago(2880),
                    "actor_role": "customer",
                    "actor_name": "Aarav Sharma",
                    "note": "Order placed successfully.",
                },
                {
                    "status": "DELIVERED",
                    "timestamp": iso_minutes_ago(2848),
                    "actor_role": "rider",
                    "actor_name": "Zoya Khan",
                    "note": "Delivered successfully.",
                },
            ],
            "created_at": iso_minutes_ago(2880),
            "updated_at": iso_minutes_ago(2848),
        },
    ]

    notifications = [
        {
            "notification_id": "ntf-seed-001",
            "order_id": "ord-1001",
            "order_number": "VB-1001",
            "event_type": "ORDER_PLACED",
            "subject": "New Order VB-1001 Placed",
            "message": "Order VB-1001 from Spice Saffron Kitchen ($26.73) has been queued for kitchen confirmation.",
            "recipient_role": "restaurant",
            "channel": "SNS",
            "delivery_mode": "local_simulated",
            "sns_message_id": "sim-sns-seed-001",
            "status": "SIMULATED_SENT",
            "created_at": iso_minutes_ago(4),
        },
        {
            "notification_id": "ntf-seed-002",
            "order_id": "ord-1002",
            "order_number": "VB-1002",
            "event_type": "ORDER_READY_FOR_PICKUP",
            "subject": "Pickup Alert: VB-1002 Ready",
            "message": "Order VB-1002 at Spice Saffron Kitchen is packed hot and ready for rider dispatch.",
            "recipient_role": "rider",
            "channel": "SNS",
            "delivery_mode": "local_simulated",
            "sns_message_id": "sim-sns-seed-002",
            "status": "SIMULATED_SENT",
            "created_at": iso_minutes_ago(6),
        },
        {
            "notification_id": "ntf-seed-003",
            "order_id": "ord-1003",
            "order_number": "VB-1003",
            "event_type": "ORDER_OUT_FOR_DELIVERY",
            "subject": "VB-1003 Out for Delivery",
            "message": "Rider Kabir Rao is en route from Napoli Woodfire Lab with your order VB-1003.",
            "recipient_role": "customer",
            "channel": "SNS",
            "delivery_mode": "local_simulated",
            "sns_message_id": "sim-sns-seed-003",
            "status": "SIMULATED_SENT",
            "created_at": iso_minutes_ago(6),
        },
    ]

    return {
        "users": users,
        "restaurants": restaurants,
        "menu_items": menu_items,
        "orders": orders,
        "notifications": notifications,
    }


# ---------------------------------------------------------------------------
# Unified Data Store (AWS DynamoDB vs Persistent Local JSON Demo Mode)
# ---------------------------------------------------------------------------
class DataStore:
    """Provides identical CRUD semantics over Amazon DynamoDB or instance/demo_data.json."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.mode = "local"
        self.mode_reason = "Local demo mode active (persistent JSON in instance/demo_data.json)."
        self.dynamodb = None
        self.sns_client = None
        self.tables: dict[str, Any] = {}
        self.sns_status = "simulated"

        self._initialize_backend()

    def _initialize_backend(self) -> None:
        if REQUESTED_MODE == "local":
            self.mode = "local"
            self.mode_reason = "APP_MODE=local explicitly configured."
            self._ensure_local_file()
            return

        if not BOTO3_AVAILABLE:
            self.mode = "local"
            self.mode_reason = "Boto3 package not installed; using local demo mode."
            self._ensure_local_file()
            return

        # Attempt AWS connection via Boto3 default credential provider chain (IAM Role on EC2)
        try:
            if REQUESTED_MODE == "aws" or (
                REQUESTED_MODE == "auto" and os.getenv("DYNAMODB_ORDERS_TABLE")
            ):
                dynamodb_res = boto3.resource("dynamodb", region_name=AWS_REGION)
                client = dynamodb_res.meta.client
                # Verify access to core table without leaking credentials
                client.describe_table(TableName=TABLE_NAMES["restaurants"])

                self.dynamodb = dynamodb_res
                self.tables = {
                    name: dynamodb_res.Table(table_name)
                    for name, table_name in TABLE_NAMES.items()
                }
                self.mode = "aws"
                self.mode_reason = f"Connected to Amazon DynamoDB in {AWS_REGION} via IAM/default chain."
                logger.info(self.mode_reason)

                if SNS_TOPIC_ARN:
                    self.sns_client = boto3.client("sns", region_name=AWS_REGION)
                    self.sns_status = "active"
                else:
                    self.sns_status = "missing_topic_arn"
                return
        except (NoCredentialsError, EndpointConnectionError, ClientError, BotoCoreError) as exc:
            logger.warning("AWS mode unavailable (%s). Falling back to local demo mode.", exc)
            self.mode = "local"
            self.mode_reason = (
                f"AWS resources unavailable ({type(exc).__name__}); safely running in local demo mode."
            )
            self._ensure_local_file()
            return

        self.mode = "local"
        self.mode_reason = (
            "No AWS deployment env vars detected (set APP_MODE=aws on EC2 with IAM Role). "
            "Running persistent Local Demo Mode."
        )
        self._ensure_local_file()

    def _ensure_local_file(self) -> None:
        with self._lock:
            if not LOCAL_DB_PATH.exists():
                self._write_local(build_seed_data())
                logger.info("Seeded local demo database at %s", LOCAL_DB_PATH)
            else:
                # Ensure all expected top-level keys exist
                data = self._read_local()
                changed = False
                for key in ("users", "restaurants", "menu_items", "orders", "notifications"):
                    if key not in data or not isinstance(data[key], list):
                        data[key] = []
                        changed = True
                if not data["restaurants"] and not data["users"]:
                    data = build_seed_data()
                    changed = True
                if changed:
                    self._write_local(data)

    def _read_local(self) -> dict[str, list[dict[str, Any]]]:
        if not LOCAL_DB_PATH.exists():
            return build_seed_data()
        with open(LOCAL_DB_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _write_local(self, data: dict[str, list[dict[str, Any]]]) -> None:
        tmp_path = LOCAL_DB_PATH.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp_path, LOCAL_DB_PATH)

    def reset_demo_data(self) -> None:
        if self.mode != "local":
            raise RuntimeError("Demo reset is only allowed in local demo mode.")
        with self._lock:
            self._write_local(build_seed_data())

    # ---- Generic Helpers ----
    def _scan_all_aws(self, table_key: str) -> list[dict[str, Any]]:
        table = self.tables[table_key]
        items: list[dict[str, Any]] = []
        resp = table.scan()
        items.extend(resp.get("Items", []))
        while "LastEvaluatedKey" in resp:
            resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
            items.extend(resp.get("Items", []))
        return [from_dynamodb_safe(i) for i in items]

    # ---- USERS ----
    def list_users(self) -> list[dict[str, Any]]:
        if self.mode == "aws":
            return self._scan_all_aws("users")
        with self._lock:
            return list(self._read_local()["users"])

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            resp = self.tables["users"].get_item(Key={"user_id": user_id})
            item = resp.get("Item")
            return from_dynamodb_safe(item) if item else None
        with self._lock:
            for u in self._read_local()["users"]:
                if u["user_id"] == user_id:
                    return dict(u)
        return None

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        normalized = email.strip().lower()
        for u in self.list_users():
            if u.get("email", "").lower() == normalized:
                return dict(u)
        return None

    def put_user(self, user: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables["users"].put_item(Item=to_dynamodb_safe(user))
            return user
        with self._lock:
            data = self._read_local()
            users = data["users"]
            for idx, existing in enumerate(users):
                if existing["user_id"] == user["user_id"]:
                    users[idx] = user
                    break
            else:
                users.append(user)
            self._write_local(data)
            return user

    # ---- RESTAURANTS ----
    def list_restaurants(self) -> list[dict[str, Any]]:
        if self.mode == "aws":
            return self._scan_all_aws("restaurants")
        with self._lock:
            return list(self._read_local()["restaurants"])

    def get_restaurant(self, restaurant_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            resp = self.tables["restaurants"].get_item(Key={"restaurant_id": restaurant_id})
            item = resp.get("Item")
            return from_dynamodb_safe(item) if item else None
        with self._lock:
            for r in self._read_local()["restaurants"]:
                if r["restaurant_id"] == restaurant_id:
                    return dict(r)
        return None

    def put_restaurant(self, restaurant: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables["restaurants"].put_item(Item=to_dynamodb_safe(restaurant))
            return restaurant
        with self._lock:
            data = self._read_local()
            items = data["restaurants"]
            for idx, existing in enumerate(items):
                if existing["restaurant_id"] == restaurant["restaurant_id"]:
                    items[idx] = restaurant
                    break
            else:
                items.append(restaurant)
            self._write_local(data)
            return restaurant

    def delete_restaurant(self, restaurant_id: str) -> bool:
        if self.mode == "aws":
            self.tables["restaurants"].delete_item(Key={"restaurant_id": restaurant_id})
            for item in self.list_menu_items(restaurant_id):
                self.delete_menu_item(restaurant_id, item["item_id"])
            return True
        with self._lock:
            data = self._read_local()
            before = len(data["restaurants"])
            data["restaurants"] = [
                r for r in data["restaurants"] if r["restaurant_id"] != restaurant_id
            ]
            data["menu_items"] = [
                m for m in data["menu_items"] if m["restaurant_id"] != restaurant_id
            ]
            self._write_local(data)
            return len(data["restaurants"]) < before

    # ---- MENU ITEMS (PK: restaurant_id, SK: item_id) ----
    def list_menu_items(self, restaurant_id: str | None = None) -> list[dict[str, Any]]:
        if self.mode == "aws":
            if restaurant_id:
                resp = self.tables["menu_items"].query(
                    KeyConditionExpression=Key("restaurant_id").eq(restaurant_id)
                )
                return [from_dynamodb_safe(i) for i in resp.get("Items", [])]
            return self._scan_all_aws("menu_items")
        with self._lock:
            all_items = self._read_local()["menu_items"]
            if restaurant_id:
                return [dict(m) for m in all_items if m["restaurant_id"] == restaurant_id]
            return [dict(m) for m in all_items]

    def get_menu_item(self, restaurant_id: str, item_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            resp = self.tables["menu_items"].get_item(
                Key={"restaurant_id": restaurant_id, "item_id": item_id}
            )
            item = resp.get("Item")
            return from_dynamodb_safe(item) if item else None
        with self._lock:
            for m in self._read_local()["menu_items"]:
                if m["restaurant_id"] == restaurant_id and m["item_id"] == item_id:
                    return dict(m)
        return None

    def put_menu_item(self, item: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables["menu_items"].put_item(Item=to_dynamodb_safe(item))
            return item
        with self._lock:
            data = self._read_local()
            items = data["menu_items"]
            for idx, existing in enumerate(items):
                if (
                    existing["restaurant_id"] == item["restaurant_id"]
                    and existing["item_id"] == item["item_id"]
                ):
                    items[idx] = item
                    break
            else:
                items.append(item)
            self._write_local(data)
            return item

    def delete_menu_item(self, restaurant_id: str, item_id: str) -> bool:
        if self.mode == "aws":
            self.tables["menu_items"].delete_item(
                Key={"restaurant_id": restaurant_id, "item_id": item_id}
            )
            return True
        with self._lock:
            data = self._read_local()
            before = len(data["menu_items"])
            data["menu_items"] = [
                m
                for m in data["menu_items"]
                if not (m["restaurant_id"] == restaurant_id and m["item_id"] == item_id)
            ]
            self._write_local(data)
            return len(data["menu_items"]) < before

    # ---- ORDERS ----
    def list_orders(self) -> list[dict[str, Any]]:
        if self.mode == "aws":
            orders = self._scan_all_aws("orders")
        else:
            with self._lock:
                orders = [dict(o) for o in self._read_local()["orders"]]
        orders.sort(key=lambda o: o.get("created_at", ""), reverse=True)
        return orders

    def get_order(self, order_id: str) -> dict[str, Any] | None:
        if self.mode == "aws":
            resp = self.tables["orders"].get_item(Key={"order_id": order_id})
            item = resp.get("Item")
            return from_dynamodb_safe(item) if item else None
        with self._lock:
            for o in self._read_local()["orders"]:
                if o["order_id"] == order_id:
                    return dict(o)
        return None

    def put_order(self, order: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables["orders"].put_item(Item=to_dynamodb_safe(order))
            return order
        with self._lock:
            data = self._read_local()
            items = data["orders"]
            for idx, existing in enumerate(items):
                if existing["order_id"] == order["order_id"]:
                    items[idx] = order
                    break
            else:
                items.append(order)
            self._write_local(data)
            return order

    def delete_order(self, order_id: str) -> bool:
        if self.mode == "aws":
            self.tables["orders"].delete_item(Key={"order_id": order_id})
            return True
        with self._lock:
            data = self._read_local()
            before = len(data["orders"])
            data["orders"] = [o for o in data["orders"] if o["order_id"] != order_id]
            self._write_local(data)
            return len(data["orders"]) < before

    # ---- NOTIFICATIONS (SNS Audit Log) ----
    def list_notifications(self, limit: int = 100) -> list[dict[str, Any]]:
        if self.mode == "aws":
            notes = self._scan_all_aws("notifications")
        else:
            with self._lock:
                notes = [dict(n) for n in self._read_local()["notifications"]]
        notes.sort(key=lambda n: n.get("created_at", ""), reverse=True)
        return notes[:limit]

    def put_notification(self, note: dict[str, Any]) -> dict[str, Any]:
        if self.mode == "aws":
            self.tables["notifications"].put_item(Item=to_dynamodb_safe(note))
            return note
        with self._lock:
            data = self._read_local()
            data["notifications"].append(note)
            # Keep the local log tidy (last 250 notifications)
            if len(data["notifications"]) > 250:
                data["notifications"] = data["notifications"][-250:]
            self._write_local(data)
            return note

    # ---- SNS Publish Wrapper ----
    def publish_notification(
        self,
        *,
        event_type: str,
        subject: str,
        message: str,
        recipient_role: str = "all",
        order_id: str = "",
        order_number: str = "",
    ) -> dict[str, Any]:
        notification_id = f"ntf-{uuid.uuid4().hex[:10]}"
        sns_message_id = f"sim-sns-{uuid.uuid4().hex[:10]}"
        delivery_mode = "local_simulated"
        status = "SIMULATED_SENT"

        if self.mode == "aws" and self.sns_client and SNS_TOPIC_ARN:
            try:
                response = self.sns_client.publish(
                    TopicArn=SNS_TOPIC_ARN,
                    Subject=subject[:100],
                    Message=json.dumps(
                        {
                            "event_type": event_type,
                            "order_id": order_id,
                            "order_number": order_number,
                            "recipient_role": recipient_role,
                            "message": message,
                            "timestamp": utc_now_iso(),
                        }
                    ),
                    MessageAttributes={
                        "event_type": {"DataType": "String", "StringValue": event_type},
                        "recipient_role": {"DataType": "String", "StringValue": recipient_role},
                    },
                )
                sns_message_id = response.get("MessageId", sns_message_id)
                delivery_mode = "aws_sns"
                status = "AWS_SNS_PUBLISHED"
                logger.info("Published SNS notification %s (%s)", sns_message_id, event_type)
            except (ClientError, BotoCoreError) as exc:
                logger.error("SNS publish failed (%s); recording locally.", exc)
                delivery_mode = "aws_sns_fallback"
                status = f"FAILED_FALLBACK: {type(exc).__name__}"
        else:
            logger.info("[LOCAL SNS SIM] %s | %s -> %s: %s", event_type, subject, recipient_role, message)

        record = {
            "notification_id": notification_id,
            "order_id": order_id,
            "order_number": order_number,
            "event_type": event_type,
            "subject": subject,
            "message": message,
            "recipient_role": recipient_role,
            "channel": "SNS",
            "delivery_mode": delivery_mode,
            "sns_message_id": sns_message_id,
            "status": status,
            "created_at": utc_now_iso(),
        }
        try:
            self.put_notification(record)
        except Exception as exc:  # pragma: no cover
            logger.error("Failed to persist notification record: %s", exc)
        return record


# ---------------------------------------------------------------------------
# Flask App Initialization
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config["SECRET_KEY"] = _load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

store = DataStore()


def current_user() -> dict[str, Any] | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = store.get_user(user_id)
    if not user:
        session.clear()
        return None
    return user


def calculate_promo(code_raw: str, subtotal: float, delivery_fee: float) -> dict[str, Any]:
    code = (code_raw or "").strip().upper()
    if not code:
        return {"valid": False, "code": "", "discount": 0.0, "message": "No promo code entered."}
    promo = PROMO_CODES.get(code)
    if not promo:
        return {"valid": False, "code": code, "discount": 0.0, "message": f"Promo code '{code}' is not valid."}
    if subtotal < promo["min_order"]:
        return {
            "valid": False,
            "code": code,
            "discount": 0.0,
            "message": f"Add ${promo['min_order'] - subtotal:.2f} more to use {code}.",
        }
    if promo["type"] == "percent":
        discount = min(subtotal * (promo["value"] / 100.0), promo["max_discount"])
    elif promo["type"] == "free_delivery":
        discount = min(delivery_fee, promo["max_discount"])
    else:
        discount = min(promo["value"], subtotal)
    return {
        "valid": True,
        "code": code,
        "discount": round_money(discount),
        "description": promo["description"],
        "message": f"Applied {code}: saved ${discount:.2f}!",
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Authentication required. Please sign in."}), 401
        return fn(user, *args, **kwargs)

    return wrapper


def role_required(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "Authentication required. Please sign in."}), 401
            if user.get("role") not in allowed_roles:
                return (
                    jsonify(
                        {
                            "error": f"Forbidden. Requires role: {', '.join(allowed_roles)}.",
                        }
                    ),
                    403,
                )
            return fn(user, *args, **kwargs)

        return wrapper

    return decorator


def page_role_guard(allowed_roles: set[str]):
    user = current_user()
    if not user:
        return redirect(url_for("auth_page", next=request.path))
    if user.get("role") not in allowed_roles:
        return redirect(url_for("index"))
    return None


@app.context_processor
def inject_globals() -> dict[str, Any]:
    user = sanitize_user(current_user())
    return {
        "current_user": user,
        "app_mode": store.mode,
        "app_region": AWS_REGION,
        "sns_status": store.sns_status,
        "promo_codes": list(PROMO_CODES.values()),
    }


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def handle_404(exc):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Resource not found."}), 404
    return render_template("index.html", not_found_message="The page you requested was not found."), 404


@app.errorhandler(500)
def handle_500(exc):
    logger.exception("Unhandled server error: %s", exc)
    if request.path.startswith("/api/"):
        return jsonify({"error": "An internal server error occurred."}), 500
    return render_template("index.html", not_found_message="Something went wrong. Please retry."), 500


# ---------------------------------------------------------------------------
# Frontend Page Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/restaurants/<restaurant_id>")
def restaurant_page(restaurant_id: str):
    restaurant = store.get_restaurant(restaurant_id)
    if not restaurant:
        return render_template("index.html", not_found_message="Restaurant not found."), 404
    return render_template("restaurant.html", restaurant=restaurant)


@app.route("/auth")
def auth_page():
    next_url = request.args.get("next", "/")
    return render_template("auth.html", next_url=next_url)


@app.route("/checkout")
def checkout_page():
    return render_template("checkout.html")


@app.route("/orders")
def orders_page():
    guard = page_role_guard({"customer", "restaurant", "rider", "admin"})
    if guard:
        return guard
    return render_template("orders.html")


@app.route("/kitchen")
def kitchen_page():
    guard = page_role_guard({"restaurant", "admin"})
    if guard:
        return guard
    return render_template("kitchen.html")


@app.route("/rider")
def rider_page():
    guard = page_role_guard({"rider", "admin"})
    if guard:
        return guard
    return render_template("rider.html")


@app.route("/admin")
def admin_page():
    guard = page_role_guard({"admin"})
    if guard:
        return guard
    return render_template("admin.html")


# ---------------------------------------------------------------------------
# System & Health APIs
# ---------------------------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify(
        {
            "status": "ok",
            "service": "VoltBite Next-Gen Online Food Delivery Platform",
            "mode": store.mode,
            "region": AWS_REGION,
            "timestamp": utc_now_iso(),
        }
    )


@app.route("/api/system/status", methods=["GET"])
def api_system_status():
    return jsonify(
        {
            "mode": store.mode,
            "mode_reason": store.mode_reason,
            "aws_region": AWS_REGION,
            "tables": TABLE_NAMES,
            "sns_configured": bool(SNS_TOPIC_ARN),
            "sns_status": store.sns_status,
            "boto3_available": BOTO3_AVAILABLE,
            "local_storage_path": "instance/demo_data.json" if store.mode == "local" else None,
        }
    )


# ---------------------------------------------------------------------------
# Authentication & User Profile APIs
# ---------------------------------------------------------------------------
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    payload = request.get_json(silent=True) or {}
    full_name = str(payload.get("full_name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    phone = str(payload.get("phone", "")).strip()
    role = str(payload.get("role", "customer")).strip().lower()
    vehicle_type = str(payload.get("vehicle_type", "")).strip()
    restaurant_name = str(payload.get("restaurant_name", "")).strip()
    restaurant_cuisine = str(payload.get("restaurant_cuisine", "Fusion")).strip()

    if len(full_name) < 2:
        return jsonify({"error": "Please enter your full name (at least 2 characters)."}), 400
    if not validate_email(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400
    if role not in {"customer", "restaurant", "rider"}:
        role = "customer"

    if store.get_user_by_email(email):
        return jsonify({"error": "An account with this email already exists."}), 409

    user_id = f"usr-{uuid.uuid4().hex[:8]}"
    restaurant_id = ""

    if role == "restaurant":
        restaurant_id = f"rest-{uuid.uuid4().hex[:8]}"
        new_rest = {
            "restaurant_id": restaurant_id,
            "name": restaurant_name or f"{full_name}'s Kitchen",
            "cuisine": restaurant_cuisine or "Fusion",
            "description": "Freshly launched kitchen partner on VoltBite.",
            "address": str(payload.get("address", "Downtown District")).strip() or "Downtown District",
            "phone": phone or "+1-555-0199",
            "rating": 5.0,
            "review_count": 0,
            "delivery_time_mins": 25,
            "delivery_fee": 2.99,
            "min_order": 10.0,
            "is_open": True,
            "image_url": "/static/images/rest-indian.jpg",
            "owner_id": user_id,
            "tags": ["New Partner"],
            "featured": False,
            "created_at": utc_now_iso(),
        }
        store.put_restaurant(new_rest)

    new_user = {
        "user_id": user_id,
        "email": email,
        "password_hash": generate_password_hash(password),
        "full_name": full_name,
        "phone": phone or "+1-555-0101",
        "role": role,
        "restaurant_id": restaurant_id,
        "addresses": [],
        "is_available": True,
        "vehicle_type": vehicle_type or ("Electric Scooter" if role == "rider" else ""),
        "earnings": 0.0,
        "created_at": utc_now_iso(),
    }
    store.put_user(new_user)

    session.permanent = True
    session["user_id"] = user_id

    store.publish_notification(
        event_type="USER_REGISTERED",
        subject=f"Welcome to VoltBite, {full_name}",
        message=f"New {role} account ({email}) registered and ready.",
        recipient_role="admin",
    )

    return jsonify({"message": "Account created successfully.", "user": sanitize_user(new_user)}), 201


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    user = store.get_user_by_email(email)
    if not user or not check_password_hash(user.get("password_hash", ""), password):
        return jsonify({"error": "Invalid email or password."}), 401

    session.permanent = True
    session["user_id"] = user["user_id"]

    return jsonify({"message": f"Welcome back, {user['full_name']}!", "user": sanitize_user(user)})


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"message": "Signed out successfully."})


@app.route("/api/auth/me", methods=["GET"])
def api_me():
    user = current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None})
    return jsonify({"authenticated": True, "user": sanitize_user(user)})


@app.route("/api/auth/profile", methods=["PUT"])
@login_required
def api_update_profile(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    if "full_name" in payload and len(str(payload["full_name"]).strip()) >= 2:
        user["full_name"] = str(payload["full_name"]).strip()
    if "phone" in payload:
        user["phone"] = str(payload["phone"]).strip()
    if user.get("role") == "rider" and "vehicle_type" in payload:
        user["vehicle_type"] = str(payload["vehicle_type"]).strip()
    store.put_user(user)
    return jsonify({"message": "Profile updated.", "user": sanitize_user(user)})


@app.route("/api/auth/addresses", methods=["POST"])
@login_required
def api_add_address(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    label = str(payload.get("label", "Other")).strip() or "Other"
    line = str(payload.get("line", "")).strip()
    instructions = str(payload.get("instructions", "")).strip()
    if len(line) < 6:
        return jsonify({"error": "Please enter a full delivery address."}), 400
    addresses = list(user.get("addresses", []))
    new_addr = {
        "id": f"addr-{uuid.uuid4().hex[:6]}",
        "label": label,
        "line": line,
        "instructions": instructions,
    }
    addresses.append(new_addr)
    user["addresses"] = addresses
    store.put_user(user)
    return jsonify({"message": "Address saved.", "address": new_addr, "addresses": addresses}), 201


@app.route("/api/auth/addresses/<addr_id>", methods=["DELETE"])
@login_required
def api_delete_address(user: dict[str, Any], addr_id: str):
    addresses = [a for a in user.get("addresses", []) if a.get("id") != addr_id]
    user["addresses"] = addresses
    store.put_user(user)
    return jsonify({"message": "Address removed.", "addresses": addresses})


# ---------------------------------------------------------------------------
# Public Restaurant Catalog & Menu APIs
# ---------------------------------------------------------------------------
@app.route("/api/restaurants", methods=["GET"])
def api_list_restaurants():
    q = request.args.get("q", "").strip().lower()
    cuisine = request.args.get("cuisine", "").strip().lower()
    open_only = request.args.get("open_only", "").lower() in {"1", "true", "yes"}
    sort_by = request.args.get("sort", "featured").strip().lower()

    restaurants = store.list_restaurants()
    all_menu_items = store.list_menu_items()
    menu_by_rest: dict[str, list[dict[str, Any]]] = {}
    for item in all_menu_items:
        menu_by_rest.setdefault(item["restaurant_id"], []).append(item)

    filtered = []
    for r in restaurants:
        r_menu = menu_by_rest.get(r["restaurant_id"], [])
        if open_only and not r.get("is_open", False):
            continue
        if cuisine and cuisine != "all" and r.get("cuisine", "").lower() != cuisine:
            continue
        if q:
            dish_match = any(
                q in m.get("name", "").lower() or q in m.get("category", "").lower()
                for m in r_menu
            )
            rest_match = (
                q in r.get("name", "").lower()
                or q in r.get("cuisine", "").lower()
                or q in r.get("description", "").lower()
                or any(q in t.lower() for t in r.get("tags", []))
            )
            if not (rest_match or dish_match):
                continue
        enriched = dict(r)
        enriched["menu_count"] = len(r_menu)
        enriched["popular_dishes"] = [
            m["name"] for m in r_menu if m.get("is_bestseller") and m.get("is_available", True)
        ][:2]
        filtered.append(enriched)

    if sort_by == "rating":
        filtered.sort(key=lambda x: x.get("rating", 0), reverse=True)
    elif sort_by == "time":
        filtered.sort(key=lambda x: x.get("delivery_time_mins", 999))
    elif sort_by == "fee":
        filtered.sort(key=lambda x: x.get("delivery_fee", 999))
    else:
        filtered.sort(key=lambda x: (bool(x.get("featured")), x.get("rating", 0)), reverse=True)

    cuisines = sorted({r.get("cuisine", "Other") for r in restaurants})
    return jsonify({"restaurants": filtered, "cuisines": cuisines, "total": len(filtered)})


@app.route("/api/restaurants/<restaurant_id>", methods=["GET"])
def api_get_restaurant(restaurant_id: str):
    restaurant = store.get_restaurant(restaurant_id)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    menu_items = store.list_menu_items(restaurant_id)
    menu_items.sort(key=lambda m: (m.get("category", ""), not m.get("is_bestseller", False), m.get("name", "")))
    categories = sorted({m.get("category", "Other") for m in menu_items})
    return jsonify({"restaurant": restaurant, "menu_items": menu_items, "categories": categories})


@app.route("/api/promos/validate", methods=["POST"])
def api_validate_promo():
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("code", "")).strip()
    subtotal = float(payload.get("subtotal", 0) or 0)
    delivery_fee = float(payload.get("delivery_fee", 0) or 0)
    result = calculate_promo(code, subtotal, delivery_fee)
    return jsonify(result), (200 if result["valid"] else 400)


# ---------------------------------------------------------------------------
# Orders & Real-Time Lifecycle APIs
# ---------------------------------------------------------------------------
@app.route("/api/orders", methods=["POST"])
@login_required
def api_create_order(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    restaurant_id = str(payload.get("restaurant_id", "")).strip()
    raw_items = payload.get("items", [])
    delivery_address = str(payload.get("delivery_address", "")).strip()
    payment_method = str(payload.get("payment_method", "Credit Card")).strip() or "Credit Card"
    promo_code = str(payload.get("promo_code", "")).strip().upper()
    notes = str(payload.get("notes", "")).strip()[:300]

    if not restaurant_id:
        return jsonify({"error": "Missing restaurant ID."}), 400
    restaurant = store.get_restaurant(restaurant_id)
    if not restaurant:
        return jsonify({"error": "Selected restaurant was not found."}), 404
    if not restaurant.get("is_open", False):
        return jsonify({"error": f"{restaurant['name']} is currently closed."}), 400
    if not isinstance(raw_items, list) or not raw_items:
        return jsonify({"error": "Your cart is empty."}), 400
    if len(delivery_address) < 6:
        return jsonify({"error": "Please enter a valid delivery address."}), 400

    # Recompute prices authoritatively from the database
    order_items = []
    subtotal = 0.0
    for entry in raw_items:
        item_id = str(entry.get("item_id", "")).strip()
        try:
            qty = int(entry.get("quantity", 0))
        except (TypeError, ValueError):
            qty = 0
        if not item_id or qty < 1 or qty > 25:
            return jsonify({"error": "Invalid item or quantity in cart."}), 400
        menu_item = store.get_menu_item(restaurant_id, item_id)
        if not menu_item:
            return jsonify({"error": f"Menu item '{item_id}' is no longer available."}), 400
        if not menu_item.get("is_available", True):
            return jsonify({"error": f"'{menu_item['name']}' is currently sold out."}), 400
        price = round_money(menu_item["price"])
        subtotal += price * qty
        order_items.append(
            {
                "item_id": menu_item["item_id"],
                "name": menu_item["name"],
                "price": price,
                "quantity": qty,
            }
        )

    subtotal = round_money(subtotal)
    min_order = round_money(restaurant.get("min_order", 0))
    if subtotal < min_order:
        return jsonify({"error": f"Minimum order for {restaurant['name']} is ${min_order:.2f}."}), 400

    delivery_fee = round_money(restaurant.get("delivery_fee", 2.99))
    tax = round_money(subtotal * TAX_RATE)
    discount = 0.0
    applied_promo = ""
    if promo_code:
        promo_res = calculate_promo(promo_code, subtotal, delivery_fee)
        if not promo_res["valid"]:
            return jsonify({"error": promo_res["message"]}), 400
        discount = promo_res["discount"]
        applied_promo = promo_res["code"]

    total = round_money(max(0.0, subtotal + delivery_fee + tax - discount))

    order_id = f"ord-{uuid.uuid4().hex[:8]}"
    order_number = f"VB-{secrets.randbelow(9000) + 1000}"
    now = utc_now_iso()

    order = {
        "order_id": order_id,
        "order_number": order_number,
        "customer_id": user["user_id"],
        "customer_name": user["full_name"],
        "customer_phone": user.get("phone", ""),
        "restaurant_id": restaurant_id,
        "restaurant_name": restaurant["name"],
        "rider_id": "",
        "rider_name": "",
        "items": order_items,
        "subtotal": subtotal,
        "delivery_fee": delivery_fee,
        "tax": tax,
        "discount": discount,
        "total": total,
        "promo_code": applied_promo,
        "payment_method": payment_method,
        "delivery_address": delivery_address,
        "notes": notes,
        "status": "PLACED",
        "rating": None,
        "review_text": "",
        "timeline": [
            {
                "status": "PLACED",
                "timestamp": now,
                "actor_role": user["role"],
                "actor_name": user["full_name"],
                "note": "Order placed successfully.",
            }
        ],
        "created_at": now,
        "updated_at": now,
    }
    store.put_order(order)

    notification = store.publish_notification(
        event_type="ORDER_PLACED",
        subject=f"New Order {order_number} Placed",
        message=f"Order {order_number} from {restaurant['name']} (${total:.2f}) queued for kitchen.",
        recipient_role="restaurant",
        order_id=order_id,
        order_number=order_number,
    )

    return jsonify({"message": f"Order {order_number} placed!", "order": order, "notification": notification}), 201


@app.route("/api/orders", methods=["GET"])
@login_required
def api_list_orders(user: dict[str, Any]):
    status_filter = request.args.get("status", "").strip().upper()
    role = user.get("role")
    orders = store.list_orders()

    if role == "customer":
        orders = [o for o in orders if o.get("customer_id") == user["user_id"]]
    elif role == "restaurant":
        rid = user.get("restaurant_id")
        orders = [o for o in orders if o.get("restaurant_id") == rid]
    elif role == "rider":
        orders = [
            o
            for o in orders
            if o.get("rider_id") == user["user_id"]
            or (o.get("status") == "READY_FOR_PICKUP" and not o.get("rider_id"))
        ]

    if status_filter and status_filter in ORDER_STATUSES:
        orders = [o for o in orders if o.get("status") == status_filter]

    return jsonify({"orders": orders, "total": len(orders)})


@app.route("/api/orders/<order_id>", methods=["GET"])
@login_required
def api_get_order(user: dict[str, Any], order_id: str):
    order = store.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found."}), 404

    role = user.get("role")
    allowed = (
        role == "admin"
        or order.get("customer_id") == user["user_id"]
        or (role == "restaurant" and order.get("restaurant_id") == user.get("restaurant_id"))
        or (
            role == "rider"
            and (
                order.get("rider_id") == user["user_id"]
                or order.get("status") == "READY_FOR_PICKUP"
            )
        )
    )
    if not allowed:
        return jsonify({"error": "You do not have access to this order."}), 403
    return jsonify({"order": order})


@app.route("/api/orders/<order_id>/status", methods=["PATCH"])
@role_required("restaurant", "rider", "admin")
def api_update_order_status(user: dict[str, Any], order_id: str):
    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status", "")).strip().upper()
    note = str(payload.get("note", "")).strip()[:240]

    if new_status not in ORDER_STATUSES:
        return jsonify({"error": f"Invalid status '{new_status}'."}), 400

    order = store.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found."}), 404

    role = user.get("role")
    if role == "restaurant" and order.get("restaurant_id") != user.get("restaurant_id"):
        return jsonify({"error": "Order does not belong to your kitchen."}), 403
    if role == "rider" and order.get("rider_id") != user["user_id"]:
        return jsonify({"error": "You are not assigned to this delivery."}), 403

    current_status = order.get("status", "")
    allowed_next = ROLE_TRANSITIONS.get(role, {}).get(current_status, [])
    if new_status not in allowed_next:
        return (
            jsonify(
                {
                    "error": f"Cannot transition order from {current_status} to {new_status} as {role}."
                }
            ),
            409,
        )

    now = utc_now_iso()
    order["status"] = new_status
    order["updated_at"] = now
    default_notes = {
        "CONFIRMED": "Accepted by kitchen.",
        "PREPARING": "Kitchen has started preparing your dishes.",
        "READY_FOR_PICKUP": "Packed fresh and waiting for delivery rider.",
        "PICKED_UP": f"Picked up by rider {user['full_name']}.",
        "OUT_FOR_DELIVERY": "On the way to your delivery address.",
        "DELIVERED": "Delivered safely. Enjoy your meal!",
        "CANCELLED": "Order cancelled.",
    }
    timeline = list(order.get("timeline", []))
    timeline.append(
        {
            "status": new_status,
            "timestamp": now,
            "actor_role": role,
            "actor_name": user["full_name"],
            "note": note or default_notes.get(new_status, ""),
        }
    )
    order["timeline"] = timeline
    store.put_order(order)

    # Credit rider earnings when delivered
    if new_status == "DELIVERED" and order.get("rider_id"):
        rider = store.get_user(order["rider_id"])
        if rider:
            payout = max(DEFAULT_RIDER_FEE_SHARE, round_money(order.get("delivery_fee", 0) + 1.50))
            rider["earnings"] = round_money(float(rider.get("earnings", 0)) + payout)
            store.put_user(rider)

    recipient_role = "rider" if new_status == "READY_FOR_PICKUP" else "customer"
    notification = store.publish_notification(
        event_type=f"ORDER_{new_status}",
        subject=f"{order['order_number']}: {new_status.replace('_', ' ').title()}",
        message=f"Order {order['order_number']} ({order['restaurant_name']}) is now {new_status.replace('_', ' ')}. {note or default_notes.get(new_status, '')}",
        recipient_role=recipient_role,
        order_id=order_id,
        order_number=order["order_number"],
    )

    return jsonify({"message": f"Order updated to {new_status}.", "order": order, "notification": notification})


@app.route("/api/orders/<order_id>/claim", methods=["POST"])
@role_required("rider", "admin")
def api_claim_order(user: dict[str, Any], order_id: str):
    order = store.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found."}), 404
    if order.get("status") != "READY_FOR_PICKUP":
        return jsonify({"error": "Only READY_FOR_PICKUP orders can be claimed."}), 409
    if order.get("rider_id"):
        return jsonify({"error": "This order has already been claimed by another rider."}), 409

    now = utc_now_iso()
    order["rider_id"] = user["user_id"]
    order["rider_name"] = user["full_name"]
    order["status"] = "PICKED_UP"
    order["updated_at"] = now
    timeline = list(order.get("timeline", []))
    timeline.append(
        {
            "status": "PICKED_UP",
            "timestamp": now,
            "actor_role": user["role"],
            "actor_name": user["full_name"],
            "note": f"Claimed & picked up by {user['full_name']}.",
        }
    )
    order["timeline"] = timeline
    store.put_order(order)

    notification = store.publish_notification(
        event_type="ORDER_PICKED_UP",
        subject=f"Rider Assigned: {order['order_number']}",
        message=f"{user['full_name']} picked up your order {order['order_number']} from {order['restaurant_name']}.",
        recipient_role="customer",
        order_id=order_id,
        order_number=order["order_number"],
    )

    return jsonify({"message": f"Order {order['order_number']} assigned to you!", "order": order, "notification": notification})


@app.route("/api/orders/<order_id>/cancel", methods=["POST"])
@login_required
def api_cancel_order(user: dict[str, Any], order_id: str):
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason", "Cancelled by user.")).strip()[:200]
    order = store.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found."}), 404

    role = user.get("role")
    if role == "customer" and order.get("customer_id") != user["user_id"]:
        return jsonify({"error": "Not authorized to cancel this order."}), 403
    if role == "restaurant" and order.get("restaurant_id") != user.get("restaurant_id"):
        return jsonify({"error": "Not authorized to cancel this order."}), 403

    if role == "customer" and order.get("status") not in {"PLACED", "CONFIRMED"}:
        return jsonify({"error": "Orders already in preparation cannot be cancelled."}), 409
    if order.get("status") in {"DELIVERED", "CANCELLED"}:
        return jsonify({"error": f"Order is already {order['status']}."}), 409

    now = utc_now_iso()
    order["status"] = "CANCELLED"
    order["updated_at"] = now
    timeline = list(order.get("timeline", []))
    timeline.append(
        {
            "status": "CANCELLED",
            "timestamp": now,
            "actor_role": role,
            "actor_name": user["full_name"],
            "note": reason,
        }
    )
    order["timeline"] = timeline
    store.put_order(order)

    notification = store.publish_notification(
        event_type="ORDER_CANCELLED",
        subject=f"Order {order['order_number']} Cancelled",
        message=f"Order {order['order_number']} was cancelled by {role}. Reason: {reason}",
        recipient_role="restaurant" if role == "customer" else "customer",
        order_id=order_id,
        order_number=order["order_number"],
    )

    return jsonify({"message": f"Order {order['order_number']} cancelled.", "order": order, "notification": notification})


@app.route("/api/orders/<order_id>/review", methods=["POST"])
@login_required
def api_review_order(user: dict[str, Any], order_id: str):
    payload = request.get_json(silent=True) or {}
    try:
        rating = int(payload.get("rating", 0))
    except (TypeError, ValueError):
        rating = 0
    review_text = str(payload.get("review_text", "")).strip()[:300]

    if rating < 1 or rating > 5:
        return jsonify({"error": "Rating must be between 1 and 5 stars."}), 400

    order = store.get_order(order_id)
    if not order:
        return jsonify({"error": "Order not found."}), 404
    if order.get("customer_id") != user["user_id"]:
        return jsonify({"error": "Only the ordering customer can submit a review."}), 403
    if order.get("status") != "DELIVERED":
        return jsonify({"error": "You can review an order once it is delivered."}), 400
    if order.get("rating") is not None:
        return jsonify({"error": "You have already rated this order."}), 409

    order["rating"] = rating
    order["review_text"] = review_text
    order["updated_at"] = utc_now_iso()
    store.put_order(order)

    # Update restaurant aggregate rating
    restaurant = store.get_restaurant(order["restaurant_id"])
    if restaurant:
        count = int(restaurant.get("review_count", 0))
        current_avg = float(restaurant.get("rating", 5.0))
        new_count = count + 1
        new_avg = round(((current_avg * count) + rating) / new_count, 1)
        restaurant["rating"] = new_avg
        restaurant["review_count"] = new_count
        store.put_restaurant(restaurant)

    return jsonify({"message": "Thank you for your feedback!", "order": order})


# ---------------------------------------------------------------------------
# Restaurant Kitchen Dashboard & Menu CRUD APIs
# ---------------------------------------------------------------------------
def _get_kitchen_restaurant(user: dict[str, Any]) -> dict[str, Any] | None:
    requested_rid = request.args.get("restaurant_id") or (request.get_json(silent=True) or {}).get("restaurant_id")
    if user.get("role") == "admin" and requested_rid:
        return store.get_restaurant(requested_rid)
    rid = user.get("restaurant_id")
    if rid:
        return store.get_restaurant(rid)
    if user.get("role") == "admin":
        all_rests = store.list_restaurants()
        return all_rests[0] if all_rests else None
    return None


@app.route("/api/kitchen/dashboard", methods=["GET"])
@role_required("restaurant", "admin")
def api_kitchen_dashboard(user: dict[str, Any]):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "No restaurant linked to this account."}), 404

    rid = restaurant["restaurant_id"]
    all_orders = [o for o in store.list_orders() if o.get("restaurant_id") == rid]
    active_orders = [o for o in all_orders if o.get("status") not in {"DELIVERED", "CANCELLED"}]
    completed_orders = [o for o in all_orders if o.get("status") == "DELIVERED"]
    menu_items = store.list_menu_items(rid)
    revenue = round_money(sum(float(o.get("subtotal", 0)) for o in completed_orders))

    return jsonify(
        {
            "restaurant": restaurant,
            "all_restaurants": store.list_restaurants() if user.get("role") == "admin" else [restaurant],
            "kpis": {
                "active_orders": len(active_orders),
                "pending_confirmation": sum(1 for o in active_orders if o.get("status") == "PLACED"),
                "preparing": sum(1 for o in active_orders if o.get("status") in {"CONFIRMED", "PREPARING"}),
                "ready_for_pickup": sum(1 for o in active_orders if o.get("status") == "READY_FOR_PICKUP"),
                "completed_orders": len(completed_orders),
                "total_revenue": revenue,
                "menu_count": len(menu_items),
            },
            "orders": all_orders,
            "menu_items": menu_items,
        }
    )


@app.route("/api/kitchen/restaurant", methods=["PATCH"])
@role_required("restaurant", "admin")
def api_update_kitchen_restaurant(user: dict[str, Any]):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    payload = request.get_json(silent=True) or {}

    if "is_open" in payload:
        restaurant["is_open"] = bool(payload["is_open"])
    if "delivery_time_mins" in payload:
        restaurant["delivery_time_mins"] = max(10, min(120, int(payload["delivery_time_mins"])))
    if "delivery_fee" in payload:
        restaurant["delivery_fee"] = round_money(max(0, float(payload["delivery_fee"])))
    if "min_order" in payload:
        restaurant["min_order"] = round_money(max(0, float(payload["min_order"])))
    if "description" in payload:
        restaurant["description"] = str(payload["description"]).strip()[:400]

    store.put_restaurant(restaurant)
    return jsonify({"message": "Restaurant settings saved.", "restaurant": restaurant})


@app.route("/api/kitchen/menu", methods=["POST"])
@role_required("restaurant", "admin")
def api_create_menu_item(user: dict[str, Any]):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    payload = request.get_json(silent=True) or {}

    name = str(payload.get("name", "")).strip()
    description = str(payload.get("description", "")).strip()[:280]
    category = str(payload.get("category", "Mains")).strip() or "Mains"
    try:
        price = round_money(float(payload.get("price", 0)))
    except (TypeError, ValueError):
        return jsonify({"error": "Price must be a valid number."}), 400

    if len(name) < 2:
        return jsonify({"error": "Dish name must be at least 2 characters."}), 400
    if price <= 0 or price > 500:
        return jsonify({"error": "Price must be between $0.01 and $500.00."}), 400

    item = {
        "restaurant_id": restaurant["restaurant_id"],
        "item_id": f"itm-{uuid.uuid4().hex[:8]}",
        "name": name,
        "description": description or "Freshly prepared house specialty.",
        "category": category,
        "price": price,
        "is_veg": bool(payload.get("is_veg", False)),
        "is_bestseller": bool(payload.get("is_bestseller", False)),
        "is_available": bool(payload.get("is_available", True)),
        "prep_time_mins": max(3, min(90, int(payload.get("prep_time_mins", 12) or 12))),
        "calories": max(0, min(3000, int(payload.get("calories", 450) or 450))),
        "updated_at": utc_now_iso(),
    }
    store.put_menu_item(item)
    return jsonify({"message": f"Added '{name}' to menu.", "item": item}), 201


@app.route("/api/kitchen/menu/<item_id>", methods=["PUT"])
@role_required("restaurant", "admin")
def api_update_menu_item(user: dict[str, Any], item_id: str):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    rid = restaurant["restaurant_id"]
    item = store.get_menu_item(rid, item_id)
    if not item:
        return jsonify({"error": "Menu item not found."}), 404

    payload = request.get_json(silent=True) or {}
    if "name" in payload and len(str(payload["name"]).strip()) >= 2:
        item["name"] = str(payload["name"]).strip()
    if "description" in payload:
        item["description"] = str(payload["description"]).strip()[:280]
    if "category" in payload and str(payload["category"]).strip():
        item["category"] = str(payload["category"]).strip()
    if "price" in payload:
        price = round_money(float(payload["price"]))
        if price <= 0 or price > 500:
            return jsonify({"error": "Price must be between $0.01 and $500.00."}), 400
        item["price"] = price
    if "is_veg" in payload:
        item["is_veg"] = bool(payload["is_veg"])
    if "is_bestseller" in payload:
        item["is_bestseller"] = bool(payload["is_bestseller"])
    if "is_available" in payload:
        item["is_available"] = bool(payload["is_available"])
    if "prep_time_mins" in payload:
        item["prep_time_mins"] = max(3, min(90, int(payload["prep_time_mins"])))
    if "calories" in payload:
        item["calories"] = max(0, min(3000, int(payload["calories"])))
    item["updated_at"] = utc_now_iso()

    store.put_menu_item(item)
    return jsonify({"message": f"Updated '{item['name']}'.", "item": item})


@app.route("/api/kitchen/menu/<item_id>/availability", methods=["PATCH"])
@role_required("restaurant", "admin")
def api_toggle_menu_availability(user: dict[str, Any], item_id: str):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    rid = restaurant["restaurant_id"]
    item = store.get_menu_item(rid, item_id)
    if not item:
        return jsonify({"error": "Menu item not found."}), 404
    payload = request.get_json(silent=True) or {}
    item["is_available"] = bool(payload.get("is_available", not item.get("is_available", True)))
    item["updated_at"] = utc_now_iso()
    store.put_menu_item(item)
    return jsonify({"message": "Availability updated.", "item": item})


@app.route("/api/kitchen/menu/<item_id>", methods=["DELETE"])
@role_required("restaurant", "admin")
def api_delete_menu_item(user: dict[str, Any], item_id: str):
    restaurant = _get_kitchen_restaurant(user)
    if not restaurant:
        return jsonify({"error": "Restaurant not found."}), 404
    rid = restaurant["restaurant_id"]
    item = store.get_menu_item(rid, item_id)
    if not item:
        return jsonify({"error": "Menu item not found."}), 404
    store.delete_menu_item(rid, item_id)
    return jsonify({"message": f"Deleted '{item['name']}' from menu."})


# ---------------------------------------------------------------------------
# Delivery Rider Console APIs
# ---------------------------------------------------------------------------
@app.route("/api/rider/dashboard", methods=["GET"])
@role_required("rider", "admin")
def api_rider_dashboard(user: dict[str, Any]):
    all_orders = store.list_orders()
    available = [
        o for o in all_orders if o.get("status") == "READY_FOR_PICKUP" and not o.get("rider_id")
    ]
    active = [
        o
        for o in all_orders
        if o.get("rider_id") == user["user_id"]
        and o.get("status") in {"PICKED_UP", "OUT_FOR_DELIVERY"}
    ]
    completed = [
        o
        for o in all_orders
        if o.get("rider_id") == user["user_id"] and o.get("status") == "DELIVERED"
    ]
    if user.get("role") == "admin" and not active and not completed:
        active = [o for o in all_orders if o.get("status") in {"PICKED_UP", "OUT_FOR_DELIVERY"}]
        completed = [o for o in all_orders if o.get("status") == "DELIVERED"][:10]

    return jsonify(
        {
            "rider": sanitize_user(user),
            "kpis": {
                "is_available": bool(user.get("is_available", True)),
                "available_pickups": len(available),
                "active_deliveries": len(active),
                "completed_deliveries": len(completed),
                "earnings": round_money(user.get("earnings", 0)),
            },
            "available_orders": available,
            "active_orders": active,
            "completed_orders": completed,
        }
    )


@app.route("/api/rider/availability", methods=["PATCH"])
@role_required("rider", "admin")
def api_rider_availability(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    user["is_available"] = bool(payload.get("is_available", not user.get("is_available", True)))
    store.put_user(user)
    state_label = "ONLINE" if user["is_available"] else "OFFLINE"
    return jsonify({"message": f"Rider status set to {state_label}.", "is_available": user["is_available"]})


# ---------------------------------------------------------------------------
# Notifications & SNS Audit Feed APIs
# ---------------------------------------------------------------------------
@app.route("/api/notifications", methods=["GET"])
def api_list_notifications():
    user = current_user()
    if not user:
        return jsonify({"notifications": [], "unread_count": 0, "mode": store.mode})

    role = user.get("role")
    notes = store.list_notifications(limit=60)
    if role != "admin":
        notes = [n for n in notes if n.get("recipient_role") in {role, "all"}]
    return jsonify(
        {
            "notifications": notes[:30],
            "count": len(notes[:30]),
            "mode": store.mode,
            "sns_status": store.sns_status,
        }
    )


# ---------------------------------------------------------------------------
# Admin Operations & AWS Monitoring APIs
# ---------------------------------------------------------------------------
@app.route("/api/admin/overview", methods=["GET"])
@role_required("admin")
def api_admin_overview(user: dict[str, Any]):
    users = [sanitize_user(u) for u in store.list_users()]
    restaurants = store.list_restaurants()
    orders = store.list_orders()
    notifications = store.list_notifications(limit=100)

    status_counts = {st: 0 for st in ORDER_STATUSES}
    gmv = 0.0
    cuisine_revenue: dict[str, float] = {}
    rest_map = {r["restaurant_id"]: r for r in restaurants}

    for o in orders:
        st = o.get("status", "PLACED")
        status_counts[st] = status_counts.get(st, 0) + 1
        if st != "CANCELLED":
            gmv += float(o.get("total", 0))
            r_cuisine = rest_map.get(o.get("restaurant_id"), {}).get("cuisine", "Other")
            cuisine_revenue[r_cuisine] = round_money(
                cuisine_revenue.get(r_cuisine, 0.0) + float(o.get("total", 0))
            )

    active_orders = sum(1 for o in orders if o.get("status") not in {"DELIVERED", "CANCELLED"})
    online_riders = sum(
        1 for u in users if u.get("role") == "rider" and u.get("is_available", False)
    )

    return jsonify(
        {
            "system": {
                "mode": store.mode,
                "mode_reason": store.mode_reason,
                "aws_region": AWS_REGION,
                "tables": TABLE_NAMES,
                "sns_topic_arn": SNS_TOPIC_ARN or "Not configured (local simulation active)",
                "sns_status": store.sns_status,
                "boto3_available": BOTO3_AVAILABLE,
            },
            "kpis": {
                "total_orders": len(orders),
                "active_orders": active_orders,
                "gmv": round_money(gmv),
                "total_restaurants": len(restaurants),
                "open_restaurants": sum(1 for r in restaurants if r.get("is_open")),
                "total_users": len(users),
                "online_riders": online_riders,
                "sns_events_sent": len(notifications),
            },
            "status_counts": status_counts,
            "cuisine_revenue": cuisine_revenue,
            "orders": orders,
            "restaurants": restaurants,
            "users": users,
            "notifications": notifications,
        }
    )


@app.route("/api/admin/users/<user_id>/role", methods=["PATCH"])
@role_required("admin")
def api_admin_update_role(user: dict[str, Any], user_id: str):
    payload = request.get_json(silent=True) or {}
    new_role = str(payload.get("role", "")).strip().lower()
    if new_role not in VALID_ROLES:
        return jsonify({"error": f"Invalid role '{new_role}'."}), 400
    target = store.get_user(user_id)
    if not target:
        return jsonify({"error": "User not found."}), 404
    target["role"] = new_role
    store.put_user(target)
    return jsonify({"message": f"Updated {target['full_name']} role to {new_role}.", "user": sanitize_user(target)})


@app.route("/api/admin/restaurants", methods=["POST"])
@role_required("admin")
def api_admin_create_restaurant(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name", "")).strip()
    cuisine = str(payload.get("cuisine", "")).strip() or "Fusion"
    description = str(payload.get("description", "")).strip()
    address = str(payload.get("address", "")).strip() or "Downtown Hub"
    delivery_time_mins = max(10, min(90, int(payload.get("delivery_time_mins", 25) or 25)))
    delivery_fee = round_money(max(0, float(payload.get("delivery_fee", 2.99) or 0)))
    min_order = round_money(max(0, float(payload.get("min_order", 10.0) or 0)))

    if len(name) < 2:
        return jsonify({"error": "Restaurant name is required."}), 400

    image_map = {
        "indian": "/static/images/rest-indian.jpg",
        "italian": "/static/images/rest-italian.jpg",
        "asian": "/static/images/rest-asian.jpg",
        "burgers": "/static/images/rest-burger.jpg",
        "healthy": "/static/images/rest-healthy.jpg",
        "desserts": "/static/images/rest-dessert.svg",
    }
    image_url = str(payload.get("image_url", "")).strip() or image_map.get(
        cuisine.lower(), "/static/images/rest-italian.png"
    )

    rid = f"rest-{uuid.uuid4().hex[:8]}"
    rest = {
        "restaurant_id": rid,
        "name": name,
        "cuisine": cuisine,
        "description": description or f"Curated {cuisine} kitchen on VoltBite.",
        "address": address,
        "phone": str(payload.get("phone", "+1-555-0299")).strip(),
        "rating": 4.8,
        "review_count": 0,
        "delivery_time_mins": delivery_time_mins,
        "delivery_fee": delivery_fee,
        "min_order": min_order,
        "is_open": True,
        "image_url": image_url,
        "owner_id": user["user_id"],
        "tags": ["New Partner"],
        "featured": False,
        "created_at": utc_now_iso(),
    }
    store.put_restaurant(rest)
    return jsonify({"message": f"Restaurant '{name}' created.", "restaurant": rest}), 201


@app.route("/api/admin/restaurants/<restaurant_id>", methods=["DELETE"])
@role_required("admin")
def api_admin_delete_restaurant(user: dict[str, Any], restaurant_id: str):
    if not store.get_restaurant(restaurant_id):
        return jsonify({"error": "Restaurant not found."}), 404
    store.delete_restaurant(restaurant_id)
    return jsonify({"message": "Restaurant and its menu items deleted."})


@app.route("/api/admin/orders/<order_id>", methods=["DELETE"])
@role_required("admin")
def api_admin_delete_order(user: dict[str, Any], order_id: str):
    if not store.get_order(order_id):
        return jsonify({"error": "Order not found."}), 404
    store.delete_order(order_id)
    return jsonify({"message": "Order record deleted."})


@app.route("/api/admin/notifications/broadcast", methods=["POST"])
@role_required("admin")
def api_admin_broadcast(user: dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    subject = str(payload.get("subject", "VoltBite Operational Alert")).strip()
    message = str(payload.get("message", "")).strip()
    recipient_role = str(payload.get("recipient_role", "all")).strip().lower()
    if recipient_role not in {"all", "customer", "restaurant", "rider"}:
        recipient_role = "all"
    if len(message) < 5:
        return jsonify({"error": "Broadcast message must be at least 5 characters."}), 400

    record = store.publish_notification(
        event_type="SYSTEM_ALERT",
        subject=subject,
        message=message,
        recipient_role=recipient_role,
    )
    return jsonify({"message": "Notification dispatched!", "notification": record}), 201


@app.route("/api/admin/reset-demo", methods=["POST"])
@role_required("admin")
def api_admin_reset_demo(user: dict[str, Any]):
    if store.mode != "local":
        return jsonify({"error": "Demo reset is disabled in AWS production mode."}), 400
    store.reset_demo_data()
    return jsonify({"message": "Local demo database reset to realistic initial seed data."})


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1").strip()
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").strip().lower() in {"1", "true", "yes"}
    logger.info("Starting VoltBite on http://%s:%d [mode=%s]", host, port, store.mode)
    app.run(host=host, port=port, debug=debug)
