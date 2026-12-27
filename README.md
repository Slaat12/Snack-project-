# Snack O'Clock

Snack O'Clock is a UPSA-only small-chops ordering website with customer accounts, an order queue for staff, and an administrator dashboard.

## How the app is hosted

The Node.js/Express web service serves the website and its API from one Render service. PostgreSQL data is stored in Neon.

- Customer sign-in and registration: `/account.html`
- Customer menu and checkout: `/menu.html`
- Customer order tracking: `/track.html`
- Administrator dashboard: `/admin-dashboard.html`
- Staff order manager: `/admin.html`
- Health check: `/api/health`

## Deploy on Render

Use a **Web Service**, not a Static Site.

- Repository: `Slaat12/Snack-project-`
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`

Set these environment variables in Render:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Neon PostgreSQL connection string for `snack_oclock_db` |
| `ADMIN_EMAIL` | Administrator sign-in email |
| `ADMIN_PASSWORD` | Strong administrator password |
| `JWT_SECRET` | Long, private signing secret for login sessions |

Never commit database credentials or passwords to GitHub. The server creates and updates the application tables when it starts. The SQL in `db/schema.sql` contains the base schema and can also be run in the Neon SQL Editor when setting up a fresh database.

## Accounts and order flow

1. Customers create an account or sign in at `/account.html`.
2. Customers browse the menu, add products to their basket, and submit an order from `/menu.html`.
3. Orders are stored in Neon and appear in the shared staff order queue at `/admin.html`.
4. Staff update order statuses. Customers can see updates in their account and use the order reference plus their phone number on `/track.html`.
5. Administrators use `/admin-dashboard.html` to manage staff, menu products, promo codes, activity, and sales reports.

## Product photos

New menu products require an uploaded JPG, PNG, or WebP image. Images are stored by the backend and served through the menu image endpoint. The administrator dashboard accepts photos up to 5 MB.

## Payments and delivery

The checkout records the customer's payment preference. It does not collect Mobile Money credentials or process online payments. Delivery fees are confirmed by the business. Delivery is limited to UPSA locations entered by the customer at checkout.

## Local development

Install dependencies and start the Node service:

```bash
npm install
npm start
```

Provide the four Render environment variables locally before starting the server. The service listens on the port supplied by the hosting environment, or port 3000 when run locally.
