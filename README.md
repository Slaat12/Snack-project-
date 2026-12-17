# Snack O'Clock demo

A responsive, interactive static ordering prototype for presenting the Snack O'Clock concept.

## Deploy to Render

1. Open Render and choose **New + → Static Site**.
2. Connect this GitHub repository: `Slaat12/Snack-project-`.
3. Use the branch containing this commit (usually `main`).
4. Leave the build command blank.
5. Set the publish directory to `.`.
6. Deploy. Render will provide a public `onrender.com` URL.

The repository also includes a `render.yaml` blueprint for a static site named `snack-oclock-demo`.

## Prototype features

- Responsive homepage and menu
- Category filters for small chops, drinks and combos
- Add/remove items, quantity controls and basket subtotal
- Checkout with customer name, phone, delivery or pickup, delivery address, landmark, requested timing, payment preference and order notes
- Demo order confirmation and reference number
- Demo orders saved in the visitor's browser using localStorage

## Demo limitations

- Menu products and prices are placeholders. Confirm the real Snack O'Clock menu and prices before launch.
- Checkout does not send an order to the business. It saves a demo record only in the visitor's browser.
- No Mobile Money or card payment is processed.
- Delivery fees are not automatically calculated; the fee is confirmed by the business.
- No real customer accounts, admin dashboard, order notifications, database or live tracking are connected.
- Product photos load from Unsplash and need an internet connection.

This prototype is for presentation and feedback only, not live ordering or payment.
