---
name: nigredo-api-surface
description: >-
  Nigredo API-surface stages: apispec (OpenAPI/Swagger), graphql (introspection), apiroute (anomaly
  replay, READ-ONLY by default), apiproto (SOAP/OData/JSON-RPC), vhostfinder, favicon pivot. Use when
  running/validating these phase-0 web stages.
---
# Nigredo API surface
All consume the in-scope web pool (urls); they skip if it's empty.
- **apispec** — discover OpenAPI/Swagger specs + parse endpoints (feeds apiroute).
- **graphql** — GraphQL introspection schema enumeration (flags open introspection).
- **apiroute** — replay routes from the discovered OpenAPI corpus, anomaly-scored. **READ-ONLY by
  default**: only GET/HEAD/OPTIONS are sent; PUT/POST/DELETE/PATCH require `apiroute_allow_writes`
  (opt-in) and emit a WARNING. Unknown methods fail closed. Unattended-safe.
- **apiproto** — parse SOAP/WSDL + OData + JSON-RPC; flag native gRPC.
- **vhostfinder** — virtual-host discovery via Host-header + TLS-SNI fuzz (needs real vhosts to find
  anything; a single-site/path-routed target yields none).
- **favicon** — favicon-hash → Shodan query; a tech/origin pivot (Shodan `http.favicon.hash:<h>` can
  surface a non-CDN origin IP — see nigredo-origin).
