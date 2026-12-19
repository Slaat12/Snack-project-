# Snack O'Clock live orders setup

The website now has the live-order connection points and a private staff order dashboard. Orders become live only after the Supabase project is configured using the steps below.

## 1. Create the database

1. Create a Supabase project at https://supabase.com.
2. Open **SQL Editor** in the project.
3. Open this repository's `supabase/schema.sql`, copy its full contents into the SQL Editor and run it.
4. In **Project Settings → API**, copy the **Project URL** and the **anon/public key**.

Do not use or publish the `service_role` key.

## 2. Connect the website

1. Open `supabase-config.js` in this repository.
2. Replace `YOUR_SUPABASE_PROJECT_URL` with the Project URL.
3. Replace `YOUR_SUPABASE_ANON_KEY` with the anon/public key.
4. Commit the changes. Render should redeploy the static website automatically.

The customer checkout will then save orders in the shared database instead of the customer's browser.

## 3. Create the staff login

1. In Supabase, open **Authentication → Users → Add user**.
2. Create the staff/admin email and a strong password.
3. Open **SQL Editor** and run this statement, replacing the email with the exact admin email:

```sql
insert into public.snack_admins (user_id)
select id from auth.users
where email = 'YOUR_ADMIN_EMAIL'
on conflict (user_id) do nothing;
```

Only users added to `snack_admins` can view or update orders.

## 4. Open the order dashboard

Visit:

`https://snack-project-rae2.onrender.com/admin.html`

Sign in with the admin email and password. The dashboard shows pending orders, customer details, order items, delivery/pickup details, payment preference, requested time, notes and subtotal. It refreshes every 15 seconds. Staff can move orders through Pending, Accepted, Preparing, Ready, Completed or Cancelled.

## 5. WhatsApp notifications

The database and dashboard are ready for live order management. Automatic WhatsApp notifications are not enabled yet. They require a WhatsApp Business Platform setup and private API credentials, which must be stored securely and must never be placed in `supabase-config.js` or other public website files.

## Important

- Until the Supabase URL and anon/public key are added, checkout remains in demo mode and does not send orders to the team.
- Test with a small sample order after configuration, then check that it appears in the admin dashboard before advertising live ordering.
- The anon/public key is designed for browser use; the database's Row Level Security policies protect order viewing and status updates.
