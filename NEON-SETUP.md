# Snack O'Clock Neon database setup

This project uses Neon PostgreSQL through a private Node/Express API. The browser never receives the database connection string.

## 1. Create the database tables

1. Open the Neon project named `snack-oclock`.
2. Select the `snack_oclock_db` database.
3. Open the SQL Editor.
4. Open `db/schema.sql` in this repository, copy the complete SQL and run it in Neon.
5. Confirm that the `orders` table was created.

## 2. Copy the Neon connection string

1. In Neon, open the project dashboard and choose **Connect**.
2. Select the `snack_oclock_db` database and the default owner role.
3. Choose the pooled connection option if available.
4. Copy the connection string. Treat it like a password. Do not put it in website code or send it in chat.

## 3. Configure the Render backend

The Node Web Service serves the customer website, the admin page, and the API from one address. This avoids cross-domain configuration: the checkout and order manager call the API on the same service. Keep the old Static Site suspended as a backup while testing; it is not needed for the live ordering flow.

In Render, use the **Web Service** connected to `Slaat12/Snack-project-`:
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`

Add these environment variables in Render:

| Key | Value |
| --- | --- |
| `DATABASE_URL` | The Neon connection string copied above |
| `ADMIN_EMAIL` | The email address for the Snack O'Clock order manager |
| `ADMIN_PASSWORD` | A new, strong password for the order manager |
| `JWT_SECRET` | A long random secret (Render can generate this) |

Save the settings and deploy. Do not add the Neon connection string to GitHub.

## 4. Open the customer website and order manager

After the Node service has deployed successfully, use its Render URL for the customer website. The same service hosts the order manager at:

`https://YOUR-RENDER-SERVICE.onrender.com/admin.html`

Check the database connection at:

`https://YOUR-RENDER-SERVICE.onrender.com/api/health`

A successful response is `{"ok":true,"database":"connected"}`.

Sign in with the `ADMIN_EMAIL` and `ADMIN_PASSWORD` values saved in Render.

## 5. Test the complete flow

1. Open the customer website.
2. Add a menu item and submit a test order.
3. Open `/admin.html` and sign in.
4. Confirm the order appears.
5. Change its status and refresh the page to confirm the change was saved.

The API recalculates item prices on the server, so customers cannot change the menu prices by editing browser requests.

## Notes

- The API limits order submissions and admin login attempts.
- The admin session expires after eight hours.
- WhatsApp notifications and online payments are not part of this database connection yet.
- The existing static Render service may need to be replaced with a Node Web Service. A static service cannot run the database API.
