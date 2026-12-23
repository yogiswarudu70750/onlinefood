# VoltBite — Next-Gen Online Food Delivery Platform

A cloud-native, multi-role online food delivery platform engineered with **Python Flask**, **Boto3**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM Instance Profiles**, and **Amazon EC2** hosting — complete with a persistent **Local Demo Mode** so the entire application runs smoothly out of the box even without AWS credentials.

---

## 1. Problem Statement

Traditional food delivery management systems often struggle with peak traffic scaling, uncoordinated multi-user role tracking, and insecure credential management. Coordinating live orders between hungry customers, restaurant kitchens, and delivery riders requires real-time synchronization, fault-tolerant cloud storage, and automated notification loops. **VoltBite** solves this by delivering secure, role-based operational control backed by DynamoDB, SNS, and least-privilege IAM policies.

---

## 2. Key Features

- **Customer Storefront (`/` & `/restaurants/<id>`):** Browse curated kitchens, filter by cuisine/veg/open status, sort by rating/ETA/fee, search dishes live, customize persistent shopping cart, and apply promo codes (`VOLT20`, `FREEDEL`, `FIRST50`).
- **Checkout & Order Placement (`/checkout`):** Server-side authoritative price & promo recalculation (never trusts client prices), saved delivery address management, payment method selection, and instant `ORDER_PLACED` SNS event publishing.
- **Live Order Tracking (`/orders`):** Real-time 6-stage visual progress bar synced every 5 seconds, full actor audit timeline, cancellation for early-stage orders, and post-delivery star rating & review submission (updates restaurant aggregate rating).
- **Restaurant Kitchen Console (`/kitchen`):** Live incoming order queue with transition buttons (`PLACED → CONFIRMED → PREPARING → READY_FOR_PICKUP`), kitchen Open/Closed toggle, KPI metrics, and full Menu Item CRUD (Add, Edit, Toggle Availability, Delete).
- **Delivery Rider Console (`/rider`):** Online/Offline duty switch, real-time pool of `READY_FOR_PICKUP` orders, atomic claim/pickup flow, delivery milestone updates (`PICKED_UP → OUT_FOR_DELIVERY → DELIVERED`), and automated earnings tracking.
- **Admin Ops & AWS Monitor (`/admin`):** Live runtime mode badge (`LOCAL DEMO` vs `AWS DYNAMODB`), GMV & cuisine revenue charts, order pipeline distribution, user role management, restaurant CRUD, order overrides, operational SNS broadcast publisher, and full SNS audit log.
- **Zero-Key Security Architecture:** Strictly uses Boto3's default credential provider chain (EC2 IAM Instance Profile in production), Werkzeug password hashing (`scrypt`/`pbkdf2`), HTTP-only signed sessions, and role-based API authorization decorators.

---

## 3. Technology Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12, Flask 3, Werkzeug, Gunicorn |
| AWS SDK | Boto3, Botocore |
| Frontend | HTML5, CSS3 (Responsive Editorial UI), Vanilla JavaScript |
| Cloud Database | Amazon DynamoDB (On-Demand `PAY_PER_REQUEST`) |
| Local Demo Database | Persistent Thread-Safe JSON (`instance/demo_data.json`) |
| Notifications | Amazon SNS (with local simulation & audit log in demo mode) |
| Access Control | AWS IAM Role + EC2 Instance Profile (Least-Privilege) |
| Hosting | Amazon EC2 (Ubuntu / Amazon Linux 2023 + Gunicorn + Nginx) |

---

## 4. Project Folder Structure

```text
onlinefood_delivery/
├── app.py                   # Single-file Flask backend (routes, REST APIs, DataStore, SNS, RBAC)
├── requirements.txt         # Python dependencies
├── .gitignore               # Excludes .venv, .env, secret keys, logs
├── .env.example             # Non-secret environment variable template
├── iam_policy.json          # Least-privilege IAM policy for EC2 Instance Profile
├── README.md                # Full architecture, AWS & local deployment guide
├── templates/
│   ├── base.html            # Shared navbar, SNS drawer, toast container, footer
│   ├── index.html           # Discovery storefront & cuisine filters
│   ├── restaurant.html      # Restaurant menu & sticky cart panel
│   ├── auth.html            # Sign in, registration & demo role switcher
│   ├── checkout.html        # Address book, promo validation & order placement
│   ├── orders.html          # Live 6-stage order tracker & reviews
│   ├── kitchen.html         # Kitchen queue & full Menu CRUD console
│   ├── rider.html           # Rider dispatch, claim pool & earnings
│   └── admin.html           # Platform analytics, AWS monitor & SNS audit log
├── static/
│   ├── css/style.css        # Modern responsive design system
│   ├── js/script.js         # Shared API client, cart state, live SNS drawer
│   └── images/              # Bespoke food & hero photography + patisserie SVG
└── instance/
    └── demo_data.json       # Auto-seeded persistent local demo database
```

---

## 5. Application Architecture

```text
[ Browser: Customer | Kitchen | Rider | Admin ]
                      │  HTTPS / REST JSON (polling 5s for live sync)
                      ▼
       [ Amazon EC2 — Nginx → Gunicorn → Flask (app.py) ]
                      │  Boto3 Default Credential Chain (EC2 IAM Role)
          ┌───────────┴────────────┐
          ▼                        ▼
  [ Amazon DynamoDB ]       [ Amazon SNS Topic ]
   • VoltBiteUsers           • ORDER_PLACED
   • VoltBiteRestaurants     • ORDER_CONFIRMED / PREPARING
   • VoltBiteMenuItems       • ORDER_READY_FOR_PICKUP
   • VoltBiteOrders          • ORDER_PICKED_UP / OUT_FOR_DELIVERY
   • VoltBiteNotifications   • ORDER_DELIVERED / CANCELLED
                             • SYSTEM_ALERT (Broadcast)
```

In **Local Demo Mode**, `DataStore` seamlessly swaps DynamoDB calls for thread-safe atomic JSON persistence in `instance/demo_data.json`, and simulates SNS publishes while logging structured message IDs (`sim-sns-...`) to the notification audit table.

---

## 6. Amazon DynamoDB Table Design

| Table Name (Env Var) | Partition Key (PK) | Sort Key (SK) | Key Attributes |
| --- | --- | --- | --- |
| `VoltBiteUsers` (`DYNAMODB_USERS_TABLE`) | `user_id` (S) | — | `email`, `password_hash`, `full_name`, `role`, `restaurant_id`, `addresses`, `is_available`, `earnings` |
| `VoltBiteRestaurants` (`DYNAMODB_RESTAURANTS_TABLE`) | `restaurant_id` (S) | — | `name`, `cuisine`, `rating`, `review_count`, `delivery_time_mins`, `delivery_fee`, `min_order`, `is_open` |
| `VoltBiteMenuItems` (`DYNAMODB_MENU_ITEMS_TABLE`) | `restaurant_id` (S) | `item_id` (S) | `name`, `category`, `price`, `is_veg`, `is_bestseller`, `is_available`, `prep_time_mins`, `calories` |
| `VoltBiteOrders` (`DYNAMODB_ORDERS_TABLE`) | `order_id` (S) | — | `order_number`, `customer_id`, `restaurant_id`, `rider_id`, `items`, `total`, `status`, `timeline`, `rating` |
| `VoltBiteNotifications` (`DYNAMODB_NOTIFICATIONS_TABLE`) | `notification_id` (S) | — | `event_type`, `subject`, `message`, `recipient_role`, `delivery_mode`, `sns_message_id`, `created_at` |

### AWS CLI Table Creation Commands

```bash
REGION="us-east-1"

aws dynamodb create-table --region $REGION --table-name VoltBiteUsers \
  --attribute-definitions AttributeName=user_id,AttributeType=S \
  --key-schema AttributeName=user_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name VoltBiteRestaurants \
  --attribute-definitions AttributeName=restaurant_id,AttributeType=S \
  --key-schema AttributeName=restaurant_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name VoltBiteMenuItems \
  --attribute-definitions AttributeName=restaurant_id,AttributeType=S AttributeName=item_id,AttributeType=S \
  --key-schema AttributeName=restaurant_id,KeyType=HASH AttributeName=item_id,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name VoltBiteOrders \
  --attribute-definitions AttributeName=order_id,AttributeType=S \
  --key-schema AttributeName=order_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb create-table --region $REGION --table-name VoltBiteNotifications \
  --attribute-definitions AttributeName=notification_id,AttributeType=S \
  --key-schema AttributeName=notification_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST
```

---

## 7. AWS IAM Role & Instance Profile (Least Privilege)

1. Open **IAM → Policies → Create policy → JSON**.
2. Paste the contents of [`iam_policy.json`](./iam_policy.json), replacing `REGION` and `ACCOUNT_ID` with your AWS region and 12-digit account ID.
3. Name the policy `VoltBiteEC2LeastPrivilegePolicy`.
4. Open **IAM → Roles → Create role → AWS Service → EC2**.
5. Attach `VoltBiteEC2LeastPrivilegePolicy` and name the role `VoltBiteEC2AppRole`.
6. Attach `VoltBiteEC2AppRole` to your EC2 instance (**Actions → Security → Modify IAM role**).
7. **Never** create or store `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` on the server or in code.

---

## 8. Amazon SNS Topic Configuration

```bash
aws sns create-topic --region us-east-1 --name voltbite-order-notifications
```

Optional email/SMS subscription for live testing:

```bash
aws sns subscribe --region us-east-1 \
  --topic-arn arn:aws:sns:us-east-1:<ACCOUNT_ID>:voltbite-order-notifications \
  --protocol email \
  --notification-endpoint ops-alerts@yourdomain.com
```

Copy the returned `TopicArn` into `SNS_TOPIC_ARN` in your EC2 environment configuration.

---

## 9. Local Installation & Execution

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### Demo Accounts (Password: `Demo@123`)

| Role | Email | Dashboard |
| --- | --- | --- |
| Customer | `customer@voltbite.io` | `/` & `/orders` |
| Restaurant Kitchen | `kitchen@voltbite.io` | `/kitchen` (Spice Saffron Kitchen) |
| Delivery Rider | `rider@voltbite.io` | `/rider` |
| Admin Operator | `admin@voltbite.io` | `/admin` |

---

## 10. Environment Variables (Non-Secret Configuration)

Copy `.env.example` to `.env` for production configuration:

```env
APP_MODE=aws
SECRET_KEY=<generate-via-python-secrets-token-hex-32>
AWS_REGION=us-east-1
DYNAMODB_USERS_TABLE=VoltBiteUsers
DYNAMODB_RESTAURANTS_TABLE=VoltBiteRestaurants
DYNAMODB_MENU_ITEMS_TABLE=VoltBiteMenuItems
DYNAMODB_ORDERS_TABLE=VoltBiteOrders
DYNAMODB_NOTIFICATIONS_TABLE=VoltBiteNotifications
SNS_TOPIC_ARN=arn:aws:sns:us-east-1:<ACCOUNT_ID>:voltbite-order-notifications
```

---

## 11. Amazon EC2 Deployment Steps

1. Launch an **Ubuntu 22.04 LTS** or **Amazon Linux 2023** `t3.small` (or `t2.micro` for lab demos) instance with Security Group allowing **HTTP (80)**, **HTTPS (443)**, and restricted **SSH (22)**.
2. Attach the `VoltBiteEC2AppRole` IAM instance profile.
3. SSH into the instance and install dependencies:
   ```bash
   sudo apt update && sudo apt install -y python3-venv python3-pip nginx git
   git clone <your-repo-url> /opt/voltbite
   cd /opt/voltbite
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env  # set APP_MODE=aws, SECRET_KEY, SNS_TOPIC_ARN
   ```
4. Start the app with **Gunicorn**:
   ```bash
   gunicorn --workers 3 --bind 127.0.0.1:8000 app:app
   ```
   (For production, configure a `systemd` unit `/etc/systemd/system/voltbite.service` and reverse proxy port 80 → `127.0.0.1:8000` via Nginx.)
5. Verify health endpoint:
   ```bash
   curl http://127.0.0.1:8000/api/health
   ```
   Confirm `"mode": "aws"` is returned.

---

## 12. Testing Checklist

- [x] Homepage, Restaurant Menu, Auth, Checkout, Orders, Kitchen, Rider, Admin pages load cleanly.
- [x] CSS, JS, and all food photography assets load with HTTP 200.
- [x] End-to-end order lifecycle tested: Customer places order → Kitchen accepts/prepares/marks ready → Rider claims/picks up/marks out for delivery/delivers → Customer submits rating.
- [x] Kitchen Menu CRUD (Create, Edit, Toggle availability, Delete) tested and persisted.
- [x] Promo code validation (`VOLT20`, `FREEDEL`, `FIRST50`) tested server-side.
- [x] Data persists across Flask restarts via `instance/demo_data.json`.
- [x] SNS notifications logged & visible in both Bell Drawer and Admin SNS Audit Log.
- [x] Unauthorized API access properly returns HTTP `401` / `403`.
