-- Snack O'Clock live order database
create extension if not exists pgcrypto;

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  order_number text not null unique,
  customer_name text not null,
  phone text not null,
  fulfillment_method text not null check (fulfillment_method in ('Delivery','Pickup')),
  delivery_location text,
  room_number text,
  payment_method text not null,
  requested_time text not null default 'As soon as possible',
  scheduled_time text,
  notes text,
  subtotal numeric(10,2) not null check (subtotal >= 0),
  items jsonb not null,
  status text not null default 'Pending'
    check (status in ('Pending','Accepted','Preparing','Ready','Completed','Cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists orders_created_at_idx on public.orders (created_at desc);
create index if not exists orders_status_idx on public.orders (status);

create table if not exists public.snack_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create or replace function public.is_snack_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.snack_admins where user_id = auth.uid()
  );
$$;

grant execute on function public.is_snack_admin() to authenticated;

alter table public.orders enable row level security;
alter table public.snack_admins enable row level security;

drop policy if exists "Customers can submit orders" on public.orders;
create policy "Customers can submit orders"
on public.orders for insert
to anon, authenticated
with check (
  length(trim(customer_name)) between 2 and 100
  and length(trim(phone)) between 7 and 25
  and jsonb_typeof(items) = 'array'
);

drop policy if exists "Admins can view orders" on public.orders;
create policy "Admins can view orders"
on public.orders for select
to authenticated
using (public.is_snack_admin());

drop policy if exists "Admins can update orders" on public.orders;
create policy "Admins can update orders"
on public.orders for update
to authenticated
using (public.is_snack_admin())
with check (public.is_snack_admin());

-- After creating your admin user in Supabase Authentication, run:
-- insert into public.snack_admins (user_id)
-- select id from auth.users where email = 'YOUR_ADMIN_EMAIL';
