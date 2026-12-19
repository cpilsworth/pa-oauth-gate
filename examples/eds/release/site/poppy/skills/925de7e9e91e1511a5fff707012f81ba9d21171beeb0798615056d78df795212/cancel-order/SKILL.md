---
name: "cancel-order"
description: "Check the selected order and request cancellation when the customer wants to stop delivery. Confirmation may be needed."
---

# Request an order cancellation

Use only for the customer’s requested task. Confirm the target resource before requesting a change. Use the operation definitions in https://www.shop.example/openapi.json.

1. Use `read` (GET /api/orders/{orderId}). Request `orders:read` only when needed.
2. Use `cancel` (POST /api/orders/{orderId}/cancel). Request `orders:cancel` only when needed. If the company requests customer confirmation, pause and let the customer confirm directly.

A 202 response means the request is pending. Never report it as completed. Respect a refusal and stop if authority is unavailable. Direct the customer to https://www.shop.example/help/cancellations for help.
