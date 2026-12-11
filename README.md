# RippleGraph

**Understand what could break, before it breaks.**

RippleGraph is a local, evidence-driven software architecture and impact analysis workbench built for the Relate hackathon. It turns supported source-code patterns into a persistent graph of software components, relationships and their evidence, helping developers explore dependencies and potential consequences of changes or failures.

![RippleGraph guided demonstration](docs/submission/home.png)

## Quick start — Docker

Requires Docker Engine or Docker Desktop with Docker Compose v2, internet access for the initial build, and a Linux amd64 container runtime. Other architectures have not been validated.

From the root of this repository:

```sh
docker compose up --build
```

Open **http://localhost:8000/** after the service becomes healthy. The launcher verifies release integrity, creates native Relate demo graphs, and checks the featured example before declaring it ready. No API key, separate database, frontend build, or previous development-phase ZIP installation is necessary in the complete release checkout.

Stop with `Ctrl+C` or `docker compose down`. A named Docker volume preserves imported projects and graph data. Do not use `docker compose down -v` unless you intend to delete that container's stored projects. The service is published only on host loopback. Stop any existing process on port 8000 before starting.

See [Docker quickstart](DOCKER-QUICKSTART.md) for verification and optional AI setup.

## Suggested judging walkthrough

1. Start on the Home screen and open **Database failure**. The authored order-fulfillment sample is analyzed by the actual engine and stored in Relate. The returned exposure witnesses connect the orders table through repository and service components to the dashboard, order-detail and shipping endpoints. The catalog endpoint has no returned exposure witness in this scenario.
2. Inspect a red path or select an affected target to see its evidence. Red denotes hypothetical failure exposure, not an observed outage.
3. Return Home and explore **Component failure**, **Change impact**, **Dependency explorer**, and **Architecture**. Expand graph components and distinguish static/declared relationships from candidate relationships.
4. Use **Analyze your own project** to upload a trusted source ZIP. Review coverage warnings, select a component from the dropdown and explore evidence-backed relationships.

![Database failure exposure visualization](docs/submission/failure.png)

## Architecture and Relate integration

```mermaid
flowchart TD
    A[Source ZIP or bundled sample] --> B[Source discovery and language-specific analysis]
    B --> C[Evidence and identity reconciliation]
    C --> D[(Embedded Relate DB)]
    D --> E[Native readback and integrity verification]
    E --> F[Python graph traversal and evidence filtering]
    F --> G[Architecture and dependencies]
    F --> H[Change and hypothetical failure impact]
    F --> I[Deterministic explanations / optional AI]
```

Relate is a core runtime dependency, not just an export format. The engine writes components and directed relationships to native graph files, preserving evidence and resolution status. A revision is published after readback and integrity verification. The workbench retrieves the stored graph for its analysis. Native persistence and queries are implemented in `backend/app/graph/project_graph_v2.py`; multi-hop impact traversal in the unified release is performed by application-side Python logic using retrieved graph data, rather than claiming that all traversal executes directly in Cypher.

The unified release entry point is `backend/app/release18a5.py`, with the workbench assets under `backend/app/workbench18a5/`, analysis modules under `backend/app/engine/`, and language workers under `backend/workers/`. This public snapshot retains the unified engine and required language workers. Historical evaluation runners, raw benchmark archives and development history remain in the private development checkout. The original integrity chain was verified before export; the clean runtime has its own SHA-256 manifest. Some engine module names retain development phase identifiers because they implement current analysis stages.

## Technology and coverage

- Python 3.14, FastAPI, native `relate-db` 1.5.0, Tree-sitter and Jedi.
- Node.js 22 and TypeScript 5.8.3 for JavaScript/TypeScript semantic tooling; Java 25 and Maven for Java tooling.
- Browser workbench with architecture grouping, expandable dependencies, source evidence, amber change impact and red failure exposure.
- Supported source patterns vary by language and framework. Python/FastAPI/SQLAlchemy, Java/Spring and JavaScript/TypeScript/Express have language-specific analysis capabilities; Go and C# parser support is not a claim of equivalent semantic or impact coverage.

## Optional AI and privacy

All guided demos and core graph analysis work without an AI key. AI is disabled by default. To try a configured live provider, stop the default service and run:

```sh
docker compose down
docker compose run --rm --service-ports ripplegraph python scripts/v2_start_container.py --host 0.0.0.0 --provider gemini
```

Replace `gemini` with `openrouter` for the other preset. Supply a supported model ID and API key at the terminal prompts. The launcher also supports custom and explicitly enabled environment configuration. Do not commit keys or embed them in images. Review the exact outbound evidence packet before approving a provider request. Provider output is explanatory and must not be treated as verified graph facts. A live provider request in this final container release has not been verified; no recorded AI response is bundled.

Use trusted projects on a trusted local machine. The application is not a public multi-tenant service or an untrusted-code sandbox. Keep the default localhost port binding. Project sources and graphs are stored locally, and approved AI requests can transmit evidence to the selected external provider.

## Verification

On Fedora, the full backend suite passed 556 tests, with one browser test initially skipped because Chromium was not on PATH. That browser test passed in a separate run (557 distinct passing tests, zero failures across the runs). The five unified release tests also passed, including native upload-to-graph. The final Docker image started successfully, reported healthy, and returned the featured demo metadata. Nine targeted tests passed inside an independent container, including the unified release, featured demo and judge UI tests. These overlap with the previous suite and are not added to the total.

```sh
docker build --target test -t ripplegraph:submission-test .
docker run --rm ripplegraph:submission-test
```

The results above refer to the full development checkout and earlier verified container, not this cleaned snapshot. The full historical suite is retained privately; the public test target contains nine focused tests and their fixture dependencies. Re-run the public test target before publishing. The optional browser regression used substituted persistence and a test provider; it is not a live-provider test. See [verification notes](docs/submission/verification.md) for the distinction between test results and measured accuracy.

## Limitations

RippleGraph is a hackathon release candidate, not a production safety guarantee. Source-only analysis cannot resolve every dynamic dispatch, runtime configuration, generated dependency, ORM operation or cross-service call. Candidate relationships and failure paths represent conditional evidence; absence of a returned path does not establish safety. Architecture grouping is source inventory, not a verified deployment topology. Graph and UI traversal have resource and display bounds. Language-specific semantic coverage is uneven. The larger unified Java smoke run was not completed in the development environment. The existing audit backlog remains open. The selected Python regression is not an independent estimate of generalization.

## Development and AI disclosure

AI tools including ChatGPT and Claude assisted development, review, testing, documentation and design. The demonstration video uses AI-assisted scripting, editing and stock synthetic narration (Hale, ElevenLabs via Creative Claw), with actual RippleGraph UI previews rather than generated application mockups or a live screen recording. The core demo graph is computed from bundled authored source, not hardcoded animation. Third-party libraries and tools retain their own licenses; see the backend requirements and tool manifests/configuration for dependencies.

Built for the Relate hackathon by Mayuresh Itankar.

## Included Relate database

RippleGraph uses Relate in persistent single-file mode.

An independently verified native demonstration database is included at:

`docs/submission/featured-graph.rl`

- Demo: Order fulfillment
- Nodes: 133
- Relationships: 115
- Persistence across restart: Verified
- Independent native database readback: Verified

The application generates its own graph revisions at startup and
stores them in the persistent Docker volume. The included database
is provided for inspection and does not replace runtime storage.
