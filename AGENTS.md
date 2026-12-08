# Repo map

Module: `github.com/SUNET/vc`. Use gopls (MCP) for definitions, references and callers instead of reading whole files.

## Services

Each service has an entrypoint in `cmd/<svc>/main.go` and logic in `internal/<svc>/`. Typical layout: `apiv1` (business logic, `Client`), `httpserver`, `grpcserver`, `db`, `cache`.

- `apigw`: gateway, auth providers, data sources, importer, inbound and outbound integrations. Calls the other services over gRPC.
- `issuer`: credential issuance, audit log.
- `registry`: token status list issuer and storage.
- `verifier`: presentation verification, notifications, middleware.
- `wallet`: wallet client logic (`cmd/wallet`).

Other entrypoints: `cmd/vc20-test-server`, `cmd/zkvegaverifyworker`.

## Shared packages (`pkg/`)

- Protocols: `openid4vci`, `openid4vp`, `oauth2`, `oauth2client`, `openidfederation`, `didcomm`, `eduapi`, `oeapi`.
- Credential formats: `sdjwtvc`, `mdoc`, `vc20`, `bbs`, `credential`.
- Crypto and trust: `crypto`, `jose`, `pki`, `trust`, `keyresolver`, `revocation`, `tokenstatuslist`.
- Infrastructure: `configuration`, `dbservice`, `sqlstore`, `cache`, `messagebroker`, `pubsub`, `grpchelpers`, `httphelpers`, `logger`, `metric`, `trace`.
- Health: `status` (aggregator and build-time variables).

## Generated and external code

- `internal/gen/`: generated from `proto/` with `make proto`. Do not edit.
- `vendor/`, `third_party/`: not project code.
