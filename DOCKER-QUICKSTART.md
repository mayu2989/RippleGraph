# RippleGraph — local judge container

This is the clean public snapshot of the verified unified engine. Docker Engine/Desktop and Compose v2, initial network access and a Linux amd64 runtime are required. The original frozen release checks ran against the complete staged development checkout before export. The new runtime manifest pins the exported engine, workers, demo source, startup scripts and runtime requirements. The public image does not contain historical benchmark archives, raw evaluation reports or regression tests. The test target is separate.

```sh
docker compose up --build -d
```

Open http://localhost:8000/ when healthy. The container prepares actual native Relate demos, without an AI key. The service binds only to host loopback and persists imported projects in its named volume. Do not use `docker compose down -v` unless you intend to delete that volume. Not a public multi-tenant service.

## Focused verification

```sh
docker build --target test -t ripplegraph:submission-test .
docker run --rm ripplegraph:submission-test
docker compose ps
curl -fsS http://localhost:8000/api/v2/projects/workbench/featured
```

The target runs nine focused tests and includes their fixture modules. Historical 557 distinct test passes and nine prior container passes were measured in the full development release. Re-run the focused tests and verify UI, ZIP import, and restart readback for this exported snapshot. The runtime image intentionally does not contain pytest or the tests.

## Optional local AI

```sh
docker compose down
docker compose run --rm --service-ports ripplegraph python scripts/v2_start_container.py --host 0.0.0.0 --provider gemini
```

Use `openrouter` instead for OpenRouter, enter the exact supported model and key at the prompts, and approve each outbound evidence packet. No recorded AI response is included. Final live-provider verification is not established by the mock tests. Do not expose the service publicly or include credentials in the repository or image.
