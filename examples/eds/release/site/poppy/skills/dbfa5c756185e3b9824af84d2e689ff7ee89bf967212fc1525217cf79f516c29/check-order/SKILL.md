---
name: "check-order"
description: "Find the current status of a specific order when a customer supplies the order reference."
---

# Check an order

Use only for the customer’s requested task. Confirm the target resource before requesting a change. Use the operation definitions in https://www.shop.example/openapi.json.

1. Use `read` (GET /api/orders/{orderId}). Request `orders:read` only when needed.

A 202 response means the request is pending. Never report it as completed. Respect a refusal and stop if authority is unavailable. Direct the customer to https://www.shop.example/help/orders for help.
