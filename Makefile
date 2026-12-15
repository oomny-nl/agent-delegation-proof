LANGUAGE ?= en
SHOW_TRACE ?= 0
export LANGUAGE SHOW_TRACE
.PHONY: demo up play recording integration test lint check down

COMPOSE := docker compose --progress quiet

.env:
	cp .env.example .env

# Start a clean stack and verify the scenarios. LANGUAGE defaults to en.
demo: up
	@$(MAKE) --no-print-directory play

# Reset lab volumes and wait for every service to be ready.
up: .env
	$(COMPOSE) down -v --remove-orphans
	$(COMPOSE) up -d --build --wait

# Replay the scenarios on the running stack. SHOW_TRACE=1 prints the Dutch trace.
play:
	@$(COMPOSE) run --rm -e LANGUAGE -e SHOW_TRACE demo

# Record the technical trace with VHS and generate a GIF with ffmpeg.
recording: up
	@$(COMPOSE) run --rm demo > /dev/null
	$(MAKE) up
	LANGUAGE=nl SHOW_TRACE=1 vhs demo/demo.tape
	ffmpeg -nostdin -y -loglevel error -i demo/demo.mp4 \
		-vf "fps=6,scale=1100:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=24:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
		docs/beeld/demo.gif

# Reset lab volumes and run the integration tests against the live stack.
integration: .env
	$(COMPOSE) down -v --remove-orphans
	$(COMPOSE) up -d --build --wait
	$(COMPOSE) run --rm tests

# Run the unit tests on the host with uv.
test:
	uv run --all-extras pytest -m "not integration"

# Check formatting, lint and types with the same extras as CI.
lint:
	uv run --all-extras ruff check .
	uv run --all-extras ruff format --check .
	uv run --all-extras ty check src tests

check: lint test integration

# Stop the lab and delete its volumes, including any previous audit records.
down:
	$(COMPOSE) down -v --remove-orphans
