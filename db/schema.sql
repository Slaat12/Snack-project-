-- Run this file in the Neon SQL Editor for the snack_oclock_db database.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS orders (
  id BIGSERIAL PRIMARY KEY,
  order_number VARCHAR(40) NOT NULL UNIQUE,
  customer_name VARCHAR(100) NOT NULL,
  phone VARCHAR(25) NOT NULL,
  fulfillment_method VARCHAR(20) NOT NULL CHECK (fulfillment_method IN ('Delivery','Pickup')),
  delivery_location VARCHAR(160),
  room_number VARCHAR(80),
  payment_method VARCHAR(40) NOT NULL,
  requested_time VARCHAR(40) NOT NULL DEFAULT 'As soon as possible',
  scheduled_time VARCHAR(10),
  notes TEXT,
  subtotal NUMERIC(10,2) NOT NULL CHECK (subtotal >= 0),
  items JSONB NOT NULL CHECK (jsonb_typeof(items) = 'array'),
  status VARCHAR(20) NOT NULL DEFAULT 'Pending'
    CHECK (status IN ('Pending','Accepted','Preparing','Ready','Completed','Cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS orders_created_at_idx ON orders (created_at DESC);
CREATE INDEX IF NOT EXISTS orders_status_idx ON orders (status);


-- Customer accounts. The server also runs these safe migrations at startup.
CREATE TABLE IF NOT EXISTS customers (
  id BIGSERIAL PRIMARY KEY,
  full_name VARCHAR(100) NOT NULL,
  phone VARCHAR(25) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  delivery_location VARCHAR(160),
  room_number VARCHAR(80),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE orders
  ADD COLUMN IF NOT EXISTS customer_id BIGINT REFERENCES customers(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS orders_customer_id_idx ON orders(customer_id, created_at DESC);


-- Employee accounts for the shared order manager.
CREATE TABLE IF NOT EXISTS staff_users (
  id BIGSERIAL PRIMARY KEY,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(160) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Keeps a record of who changed an order and when.
CREATE TABLE IF NOT EXISTS order_activity (
  id BIGSERIAL PRIMARY KEY,
  order_id BIGINT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  staff_id BIGINT REFERENCES staff_users(id) ON DELETE SET NULL,
  actor_role VARCHAR(20) NOT NULL CHECK (actor_role IN ('staff','admin','system')),
  action VARCHAR(40) NOT NULL,
  old_status VARCHAR(20),
  new_status VARCHAR(20),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS order_activity_created_idx ON order_activity(created_at DESC);
CREATE INDEX IF NOT EXISTS order_activity_staff_idx ON order_activity(staff_id, created_at DESC);
