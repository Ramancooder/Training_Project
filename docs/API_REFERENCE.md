# PhishGuard JSON API — v1

The JSON API reuses the same Python URL-analysis function and SQLite history as the browser dashboard. It only inspects the submitted URL text; it never fetches the destination.

Base URL during local development: `http://127.0.0.1:5000`

## Authentication

By default, API-key authentication is disabled for local development. For a public deployment, set `PHISHGUARD_API_KEY` in the hosting provider's environment settings. When set, API endpoints other than the discovery endpoint require this header:

```text
X-PhishGuard-API-Key: YOUR_SECRET_VALUE
```

Do not commit the key to GitHub. Use HTTPS when sending API requests. The API does not include per-user accounts, CORS configuration or built-in rate limiting; use an API gateway or reverse proxy for public high-volume integrations.

## Endpoints

### `GET /api/v1`

Returns the API version, route list, authentication status and analysis limitations.

### `POST /api/v1/scan`

Request:

```http
POST /api/v1/scan
Content-Type: application/json

{"url":"https://example.com/login"}
```

Success: `201 Created`

The response contains `report` and `saved_to_history`. The report includes the input and normalized URL, Unicode and ASCII hostname forms, registered-domain best-effort values, risk score, risk band, finding objects, rule version, URL lengths and a UTC analysis timestamp.

### `GET /api/v1/history?limit=10`

Returns the most recent saved records. `limit` must be an integer from 1 through 50. This endpoint returns the same scan-history table used by the dashboard.

### `GET /api/v1/stats`

Returns aggregate counts and an average risk score calculated across all stored scan-history rows, not just the latest 10 shown on the dashboard.

### `GET /api/v1/rules`

Returns the rule catalogue, configured point weights, rule version and score bands.

## Error responses

Errors use JSON with an `error` message and `status` value:

- `400`: missing or invalid URL, malformed JSON object, or invalid history limit.
- `401`: API key missing or incorrect when API-key protection is configured.
- `413`: request body exceeds the 16 KB application limit.
- `415`: scan request is not sent as `application/json`.
- `500`: scan-history database operation failed.

## Example requests

Without API-key protection:

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://paypa1.com/"}'

curl "http://127.0.0.1:5000/api/v1/history?limit=10"
curl http://127.0.0.1:5000/api/v1/stats
curl http://127.0.0.1:5000/api/v1/rules
```

With API-key protection enabled, add:

```bash
-H "X-PhishGuard-API-Key: YOUR_SECRET_VALUE"
```

The score is an additive heuristic, not a probability. A finding is a review signal and can be a false positive. The JSON API does not add DNS reputation, TLS checks, redirect expansion, live threat intelligence, page inspection or machine learning.
