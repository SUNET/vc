BUMP         ?= patch
FORCE        ?=
SKILLS_REPO  ?= masv3971/central
CENTRAL_SYNC_BIN ?= /usr/local/bin
# Extra image tag docker-release moves to the new build (empty to skip).
DOCKER_EXTRA_TAG ?= dev
# Image tags release-prod and release-demo promote a released vX.Y.Z to.
PROD_TAG ?= latest
DEMO_TAG ?= demo
# Full image name without tag. Setting it above the include line turns on the shared docker-* targets.
IMAGE ?=
DOCKERFILE ?= Dockerfile
DOCKER_CONTEXT ?= .
# Extra arguments for docker build, for example --build-arg X=y.
DOCKER_BUILD_ARGS ?=
# Space-separated tags only the release targets may use, besides vX.Y.Z. Set it empty above the include line to turn the guard off.
RESERVED_TAGS ?= latest testing demo dev
# Space-separated compose files. Setting it above the include line turns on the shared start, stop and restart targets.
COMPOSE_FILES ?=
# Environments the tooling targets cover. Detected from the repo; to choose, set
# ENVS = go python in your Makefile above the include line, or pass ENVS= to make.
SUPPORTED_ENVS := go python
ENVS ?= $(strip $(if $(wildcard go.mod),go) $(if $(or $(wildcard pyproject.toml),$(wildcard requirements*.txt),$(wildcard requirements*.in),$(wildcard setup.py),$(wildcard Pipfile)),python))
$(foreach e,$(ENVS),$(if $(filter $(e),$(SUPPORTED_ENVS)),,$(error Unsupported ENVS entry '$(e)'; supported: $(SUPPORTED_ENVS))))
# Directories ruff, bandit and pytest check.
PYTHON_DIRS ?= .
# Installed by python-tools-install; pin with ruff==0.6.9 and so on.
PYTHON_TOOLS ?= ruff bandit pip-audit pytest
# Virtualenv python-vulncheck audits when the repo has no uv.lock or requirements*.txt, for example .venv.
PYTHON_VENV ?=
# Go tool versions for go-tools-install; pin them (for example v2.22.0) to stop tracking latest.
GOSEC_VERSION ?= latest
GOVULNCHECK_VERSION ?= latest
STATICCHECK_VERSION ?= latest
GOFUMPT_VERSION ?= latest
PINACT_VERSION ?= latest
DEADCODE_VERSION ?= latest
# Space-separated directories gosec skips, for example internal/gen.
GOSEC_EXCLUDE_DIRS ?=
# Flags for deadcode. -test makes test functions entry points.
DEADCODE_FLAGS ?= -test
# Extra flags for go test, for example -v -cover.
GO_TEST_FLAGS ?=
# Shared targets this repo does not want. Only test honors it: CENTRAL_SKIP = test, above the include line.
CENTRAL_SKIP ?=

# True only for a target with its own rule. make marks a name that is merely listed as a
# prerequisite "Not a target", and reading the database runs no recipe. Use inside a recipe: $(call defines,$$t)
_HASH := \#
defines = $(_SUBMAKE) --no-print-directory -qp __central_inert__ 2>/dev/null | awk -v t="$(1):" 'prev != "$(_HASH) Not a target:" && index($$0, t) == 1 { f = 1 } { prev = $$0 } END { exit !f }'

# Fails with a hint when a tool is not on PATH: $(call need,gosec,go-tools-install)
need = @command -v $(1) >/dev/null 2>&1 || { echo "Error: $(1) is not installed. Run 'make $(2)'."; exit 1; }
need-go = @command -v go >/dev/null 2>&1 || { echo "Error: go is not installed."; exit 1; }
no-env = @[ -n "$(ENVS)" ] || { echo "Error: no supported environment found. Set ENVS = $(SUPPORTED_ENVS) above the include line."; exit 1; }

# make -n runs any recipe that contains a literal $(MAKE); this keeps _release a dry run.
_SUBMAKE := $(MAKE)
# The docker preflights read make's database with -qp, so no recipe runs. make -n would still
# run recipes that start with + or contain $(MAKE).

.PHONY: release docker-release _release release-prod release-demo _promote get_release-tag gh-install gh-auth central-sync-install \
	formatting lint security vulncheck test update tools-install \
	gosec staticcheck deadcode go-formatting go-lint go-security go-vulncheck go-deadcode go-test go-update go-tools-install \
	python-formatting python-lint python-security python-vulncheck python-test python-update python-tools-install \
	_pinact-check update-actions pinact-install

# Installs the latest central-sync.sh release asset into $(CENTRAL_SYNC_BIN), with sudo if needed.
central-sync-install:
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then \
		gh release download --repo "$(SKILLS_REPO)" --pattern central-sync.sh --dir "$$tmp"; \
	else \
		curl -fsSL -o "$$tmp/central-sync.sh" "https://github.com/$(SKILLS_REPO)/releases/latest/download/central-sync.sh"; \
	fi; \
	if [ -w "$(CENTRAL_SYNC_BIN)" ]; then SUDO=; else SUDO=sudo; fi; \
	$$SUDO install -m 755 "$$tmp/central-sync.sh" "$(CENTRAL_SYNC_BIN)/central-sync.sh"; \
	echo "installed $(CENTRAL_SYNC_BIN)/central-sync.sh"

gh-install:
	@if ! command -v gh >/dev/null 2>&1; then \
		sudo mkdir -p -m 755 /etc/apt/keyrings && \
		curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | \
			sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg > /dev/null && \
		sudo chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg && \
		echo "deb [arch=$$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" | \
			sudo tee /etc/apt/sources.list.d/github-cli.list > /dev/null && \
		sudo apt-get update && \
		sudo apt-get install -y gh; \
	else \
		echo "gh already installed: $$(gh --version | head -1)"; \
	fi

gh-auth: gh-install
	@if gh auth status >/dev/null 2>&1; then \
		gh auth status; \
	else \
		gh auth login; \
	fi

get_release-tag: ## Show the latest vX.Y.Z tag
	@t=$$(git tag -l "v*" --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); echo "$${t:-v0.0.0}"

# Tags the next vX.Y.Z and pushes it.
release: _release ## Tag and push the next release (BUMP=major|minor|patch)

# Same as release, plus Docker images. The project defines docker-build, docker-push
# and docker-tag; each gets VERSION=<tag> (docker-tag also NEWTAG=) and _RELEASE_MODE=1.
docker-release: RELEASE_DOCKER = 1
docker-release: _release ## Like release, and build and push Docker images (BUMP=major|minor|patch)

_release:
	@set -e; \
	echo "$(BUMP)" | grep -qE '^(major|minor|patch)$$' || \
		{ echo "Error: BUMP must be major, minor, or patch (got: $(BUMP))"; exit 1; }; \
	if [ "$(FORCE)" != "true" ]; then \
		[ "$$(git rev-parse --abbrev-ref HEAD)" = main ] || \
			{ echo "Error: not on main (use FORCE=true to override)"; exit 1; }; \
		git diff --quiet HEAD || \
			{ echo "Error: working tree is dirty (use FORCE=true to override)"; exit 1; }; \
		[ -z "$$(git ls-files --others --exclude-standard -- CHANGELOG.md)" ] || \
			{ echo "Error: CHANGELOG.md is untracked (use FORCE=true to override)"; exit 1; }; \
	fi; \
	if [ -n "$(RELEASE_DOCKER)" ]; then \
		for t in docker-build docker-push $(if $(DOCKER_EXTRA_TAG),docker-tag); do \
			$(call defines,$$t) || \
				{ echo "Error: docker-release needs a $$t target in this Makefile"; exit 1; }; \
		done; \
	fi; \
	LATEST=$$(git tag -l "v*" --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1); \
	LATEST=$${LATEST:-v0.0.0}; \
	if [ "$$LATEST" != v0.0.0 ] && [ -z "$$(git ls-remote --tags origin "refs/tags/$$LATEST")" ]; then \
		echo "Error: $$LATEST is not on origin, likely a failed release. Push it, or remove it with 'git tag -d $$LATEST' and undo its changelog commit."; exit 1; \
	fi; \
	CURRENT=$${LATEST#v}; \
	MAJOR=$$(echo "$$CURRENT" | cut -d. -f1); \
	MINOR=$$(echo "$$CURRENT" | cut -d. -f2); \
	PATCH=$$(echo "$$CURRENT" | cut -d. -f3); \
	case "$(BUMP)" in \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0 ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0 ;; \
		patch) PATCH=$$((PATCH + 1)) ;; \
	esac; \
	NEW_TAG="v$$MAJOR.$$MINOR.$$PATCH"; \
	echo ""; \
	echo "$$LATEST -> $$NEW_TAG"; \
	echo ""; \
	if git rev-parse "$$NEW_TAG" >/dev/null 2>&1; then \
		echo "Error: tag $$NEW_TAG already exists"; exit 1; \
	fi; \
	bash .central/release-changelog.sh "$$NEW_TAG" "$$LATEST"; \
	git add CHANGELOG.md; \
	git diff --cached --quiet -- CHANGELOG.md || git commit -m "chore: changelog for $$NEW_TAG" -- CHANGELOG.md; \
	if [ -n "$(RELEASE_DOCKER)" ]; then \
		echo "Building Docker images for $$NEW_TAG before creating the git tag..."; \
		$(_SUBMAKE) docker-build VERSION=$$NEW_TAG _RELEASE_MODE=1; \
	fi; \
	git tag -a "$$NEW_TAG" -m "Release $$NEW_TAG"; \
	git push --atomic origin HEAD "$$NEW_TAG"; \
	echo ""; \
	echo "==> $$NEW_TAG pushed"; \
	echo ""; \
	if [ -n "$(RELEASE_DOCKER)" ]; then \
		echo "Pushing Docker images for $$NEW_TAG..."; \
		P="make docker-push VERSION=$$NEW_TAG _RELEASE_MODE=1"; \
		T="make docker-tag VERSION=$$NEW_TAG NEWTAG=$(DOCKER_EXTRA_TAG) _RELEASE_MODE=1"; \
		X="make docker-push VERSION=$(DOCKER_EXTRA_TAG) _RELEASE_MODE=1"; \
		fail() { echo "Error: $$NEW_TAG is tagged and pushed, but $$1 failed. Run the rest by hand:"; shift; for c in "$$@"; do echo "  $$c"; done; exit 1; }; \
		$(_SUBMAKE) docker-push VERSION=$$NEW_TAG _RELEASE_MODE=1 || fail "docker-push of $$NEW_TAG" "$$P" $(if $(DOCKER_EXTRA_TAG),"$$T" "$$X"); \
		if [ -n "$(DOCKER_EXTRA_TAG)" ]; then \
			$(_SUBMAKE) docker-tag VERSION=$$NEW_TAG NEWTAG=$(DOCKER_EXTRA_TAG) _RELEASE_MODE=1 || fail "docker-tag $(DOCKER_EXTRA_TAG)" "$$T" "$$X"; \
			$(_SUBMAKE) docker-push VERSION=$(DOCKER_EXTRA_TAG) _RELEASE_MODE=1 || fail "docker-push of $(DOCKER_EXTRA_TAG)" "$$X"; \
		fi; \
		echo ""; \
		echo "==> Docker images pushed for $$NEW_TAG$(if $(DOCKER_EXTRA_TAG), (:$(DOCKER_EXTRA_TAG)))"; \
		echo ""; \
	fi

# Promote a released image to :$(PROD_TAG) without rebuilding. TAG=vX.Y.Z picks the version, default newest.
# The project defines docker-pull, docker-tag and docker-push; each gets _RELEASE_MODE=1.
# Each target runs _promote in its own sub-make; a shared prerequisite runs once per invocation.
release-prod: ## Promote a release tag to $(PROD_TAG) (TAG=vX.Y.Z, default newest)
	@$(_SUBMAKE) --no-print-directory _promote PROMOTE_TO=$(PROD_TAG)

release-demo: ## Promote a release tag to $(DEMO_TAG) (TAG=vX.Y.Z, default newest)
	@$(_SUBMAKE) --no-print-directory _promote PROMOTE_TO=$(DEMO_TAG)

_promote:
	@set -e; \
	for t in docker-pull docker-tag docker-push; do \
		$(call defines,$$t) || \
			{ echo "Error: promotion needs a $$t target in this Makefile"; exit 1; }; \
	done; \
	if [ -n "$(TAG)" ]; then \
		SRC_TAG=$$(echo "$(TAG)" | sed 's#^refs/tags/##'); \
	else \
		SRC_TAG=$$(git tag -l "v*" --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$$' | head -n1 || true); \
		[ -n "$$SRC_TAG" ] || { echo "Error: no version tags found. Run 'make docker-release' first."; exit 1; }; \
	fi; \
	echo "$$SRC_TAG" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$$' || \
		{ echo "Error: TAG must match vX.Y.Z (got: $$SRC_TAG)"; exit 1; }; \
	echo ""; \
	echo "Promoting $$SRC_TAG -> $(PROMOTE_TO)"; \
	echo ""; \
	$(_SUBMAKE) docker-pull VERSION=$$SRC_TAG _RELEASE_MODE=1; \
	$(_SUBMAKE) docker-tag VERSION=$$SRC_TAG NEWTAG=$(PROMOTE_TO) _RELEASE_MODE=1; \
	$(_SUBMAKE) docker-push VERSION=$(PROMOTE_TO) _RELEASE_MODE=1; \
	echo ""; \
	echo "==> Promotion complete for $$SRC_TAG (:$(PROMOTE_TO))"; \
	echo ""

need-docker = @command -v docker >/dev/null 2>&1 || { echo "Error: docker is not installed. See https://docs.docker.com/engine/install/."; exit 1; }

.PHONY: _check-reserved-tag

# Fails when VERSION or NEWTAG is a reserved tag or vX.Y.Z. The release targets pass _RELEASE_MODE=1.
# Always declared, so a repo's own target can depend on it; with RESERVED_TAGS empty it does nothing.
_check-reserved-tag:
ifneq ($(strip $(RESERVED_TAGS)),)
ifneq ($(_RELEASE_MODE),1)
	@for val in "$(VERSION)" "$(NEWTAG)"; do \
		if echo "$$val" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$$'; then \
			echo "Error: '$$val' is a reserved semver tag. Use 'make docker-release', 'make release-prod', or 'make release-demo' instead."; exit 1; \
		fi; \
		for reserved in $(RESERVED_TAGS); do \
			if [ "$$val" = "$$reserved" ]; then \
				echo "Error: '$$val' is a reserved tag. Use 'make docker-release', 'make release-prod', or 'make release-demo' instead."; exit 1; \
			fi; \
		done; \
	done
endif
endif

# Opt-in: nothing below exists unless the repo sets IMAGE above the include line.
ifneq ($(strip $(IMAGE)),)
# Defaulted here, not above, so a repo without IMAGE keeps its own VERSION check.
VERSION ?= local

.PHONY: docker-build docker-push docker-tag docker-pull

docker-build: _check-reserved-tag ## Build $(IMAGE):$(VERSION)
	$(need-docker)
	docker build --tag "$(IMAGE):$(VERSION)" --file "$(DOCKERFILE)" $(DOCKER_BUILD_ARGS) "$(DOCKER_CONTEXT)"

docker-push: _check-reserved-tag ## Push $(IMAGE):$(VERSION); :latest needs FORCE=true
	$(need-docker)
	@if [ "$(VERSION)" = "latest" ] && [ "$(FORCE)" != "true" ] && [ -z "$(_RELEASE_MODE)" ]; then \
		echo "Error: refusing to push $(IMAGE):$(VERSION). Set VERSION=vX.Y.Z or pass FORCE=true to override."; exit 1; \
	fi
	docker push "$(IMAGE):$(VERSION)"

docker-tag: _check-reserved-tag ## Tag $(IMAGE):$(VERSION) as $(IMAGE):$(NEWTAG) (NEWTAG=...)
	$(need-docker)
	@[ -n "$(NEWTAG)" ] || { echo "Error: NEWTAG is required, for example make docker-tag VERSION=v1.2.3 NEWTAG=dev"; exit 1; }
	docker tag "$(IMAGE):$(VERSION)" "$(IMAGE):$(NEWTAG)"

docker-pull: _check-reserved-tag ## Pull $(IMAGE):$(VERSION)
	$(need-docker)
	docker pull "$(IMAGE):$(VERSION)"
endif

# Opt-in: nothing below exists unless the repo sets COMPOSE_FILES above the include line.
ifneq ($(strip $(COMPOSE_FILES)),)
need-compose = $(need-docker); for f in $(COMPOSE_FILES); do [ -f "$$f" ] || { echo "Error: compose file $$f does not exist."; exit 1; }; done
compose = docker compose $(addprefix -f ,$(COMPOSE_FILES))

.PHONY: start stop restart

start: ## Start the compose services (COMPOSE_FILES)
	$(need-compose)
	$(compose) up -d --remove-orphans

# Removes the containers and keeps the volumes.
stop: ## Stop and remove the compose containers
	$(need-compose)
	$(compose) rm -s -f

# Two recipe lines, not prerequisites, so make -j cannot run start before stop.
restart: ## Run stop, then start
	+@$(_SUBMAKE) --no-print-directory -f $(firstword $(MAKEFILE_LIST)) stop
	+@$(_SUBMAKE) --no-print-directory -f $(firstword $(MAKEFILE_LIST)) start
endif

# Tooling. formatting, lint, security, vulncheck, update and tools-install run the matching
# <env>-<action> target for every environment in ENVS (see the top of this file).
formatting: ; $(no-env)
lint: ; $(no-env)
security: ; $(no-env)
vulncheck: ; $(no-env)

formatting: $(addsuffix -formatting,$(ENVS))
lint: $(addsuffix -lint,$(ENVS))
security: $(addsuffix -security,$(ENVS))
vulncheck: $(addsuffix -vulncheck,$(ENVS))

# Not defined at all when skipped, so the repo's own test target runs without an overriding-recipe warning.
ifeq ($(filter test,$(CENTRAL_SKIP)),)
test: ; $(no-env)
test: $(addsuffix -test,$(ENVS))
endif

# update and tools-install are ordered recipes, not prerequisites, so make -j cannot reorder them.
# pinact is checked first, so a missing tool changes nothing.
update:
	$(no-env)
	@set -e; \
	$(_SUBMAKE) --no-print-directory _pinact-check; \
	for e in $(ENVS); do $(_SUBMAKE) --no-print-directory $$e-update; done; \
	$(_SUBMAKE) --no-print-directory update-actions

tools-install:
	$(no-env)
	@set -e; \
	for e in $(ENVS); do $(_SUBMAKE) --no-print-directory $$e-tools-install; done; \
	$(if $(wildcard .github/workflows),$(_SUBMAKE) --no-print-directory pinact-install)

# Names kept from the Go-only version. Explicit recipes, so a project's own gosec, staticcheck or
# deadcode is replaced (with make's overriding-recipe warning) instead of running after the shared one.
gosec:
	@$(_SUBMAKE) --no-print-directory go-security
staticcheck:
	@$(_SUBMAKE) --no-print-directory go-lint
deadcode:
	@$(_SUBMAKE) --no-print-directory go-deadcode

# Listed first in update, so a missing pinact stops it before any dependency changes.
_pinact-check:
	@if [ -d .github/workflows ]; then \
		command -v pinact >/dev/null 2>&1 || { echo "Error: pinact is not installed. Run 'make tools-install'."; exit 1; }; \
	fi

# pinact pins the workflows, whatever the language. Skipped when there are none.
update-actions:
	@if [ -d .github/workflows ]; then echo "pinact run --update"; pinact run --update; fi

# pinact is a Go binary, so a repo without Go needs go on the machine or a release binary.
pinact-install: ## Install pinact when the repo has workflows
	@if command -v pinact >/dev/null 2>&1; then echo "pinact already installed"; \
	elif command -v go >/dev/null 2>&1; then echo "go install pinact"; go install github.com/suzuki-shunsuke/pinact/v3/cmd/pinact@$(PINACT_VERSION); \
	else echo "Error: pinact is not installed and go is missing. Install a pinact release binary."; exit 1; fi

# Go
go-security: ## Run gosec (GOSEC_EXCLUDE_DIRS skips directories)
	$(call need,gosec,go-tools-install)
	gosec -color -tests $(addprefix -exclude-dir=,$(GOSEC_EXCLUDE_DIRS)) ./...

go-lint: ## Run staticcheck
	$(call need,staticcheck,go-tools-install)
	staticcheck ./...

go-vulncheck: ## Run govulncheck on the packages
	$(call need,govulncheck,go-tools-install)
	govulncheck -scan package ./...

go-deadcode: ## Report unreachable functions (DEADCODE_FLAGS adds flags)
	$(call need,deadcode,go-tools-install)
	deadcode $(DEADCODE_FLAGS) ./...

go-formatting: ## Format Go code with gofumpt
	$(call need,gofumpt,go-tools-install)
	gofumpt -l -w .

go-test: ## Run go test (GO_TEST_FLAGS adds flags)
	$(call need-go)
	go test $(GO_TEST_FLAGS) ./...

go-update: ## Update Go modules
	$(call need-go)
	GOFLAGS="" go get -u ./...
	GOFLAGS="" go mod tidy
	@if [ -d vendor ]; then echo "go mod vendor"; go mod vendor; fi

go-tools-install: ## Install gosec, govulncheck, staticcheck, deadcode, gofumpt and pinact
	$(call need-go)
	go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	go install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION)
	go install mvdan.cc/gofumpt@$(GOFUMPT_VERSION)
	go install github.com/suzuki-shunsuke/pinact/v3/cmd/pinact@$(PINACT_VERSION)

# Python. ruff formats and lints, bandit scans the code, pip-audit checks dependencies.
python-formatting: ## Format Python code with ruff
	$(call need,ruff,python-tools-install)
	ruff format $(PYTHON_DIRS)

python-lint: ## Lint Python code with ruff
	$(call need,ruff,python-tools-install)
	ruff check $(PYTHON_DIRS)

python-security: ## Run bandit on the Python code
	$(call need,bandit,python-tools-install)
	bandit -q -r $(PYTHON_DIRS)

python-test: ## Run pytest
	$(call need,pytest,python-tools-install)
	pytest $(PYTHON_DIRS)

# pip-audit is installed by pipx, so it never sees the project's environment. Audit an explicit
# source and fail when there is none, so a clean exit always means something was checked.
python-vulncheck: ## Audit Python dependencies (uv.lock, requirements*.txt or PYTHON_VENV)
	$(call need,pip-audit,python-tools-install)
	@set -e; \
	if [ -f uv.lock ]; then \
		command -v uv >/dev/null 2>&1 || { echo "Error: uv is not installed."; exit 1; }; \
		tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
		uv export --no-hashes --no-emit-project --format requirements-txt > "$$tmp"; \
		echo "pip-audit --no-deps -r <uv.lock export>"; pip-audit --no-deps -r "$$tmp"; \
	elif ls requirements*.txt >/dev/null 2>&1; then \
		for f in requirements*.txt; do echo "pip-audit -r $$f"; pip-audit -r "$$f" || exit 1; done; \
	elif [ -n "$(PYTHON_VENV)" ]; then \
		p=$$(ls -d $(PYTHON_VENV)/lib/python*/site-packages 2>/dev/null | head -n1); \
		[ -n "$$p" ] || { echo "Error: no site-packages under $(PYTHON_VENV)"; exit 1; }; \
		echo "pip-audit --path $$p"; pip-audit --path "$$p"; \
	else \
		echo "Error: nothing to audit: no uv.lock, no requirements*.txt and PYTHON_VENV is not set."; exit 1; \
	fi

# Uses uv when the repo has a uv.lock, otherwise pip-compile for pinned requirements files.
python-update: ## Update Python dependencies
	@if [ -f uv.lock ]; then \
		command -v uv >/dev/null 2>&1 || { echo "Error: uv is not installed."; exit 1; }; \
		echo "uv lock --upgrade"; uv lock --upgrade; \
	elif ls requirements*.in >/dev/null 2>&1; then \
		command -v pip-compile >/dev/null 2>&1 || { echo "Error: pip-compile is not installed. pip install pip-tools."; exit 1; }; \
		for f in requirements*.in; do echo "pip-compile --upgrade $$f"; pip-compile --upgrade "$$f" || exit 1; done; \
	else \
		echo "Error: nothing to update: no uv.lock and no requirements*.in. Update your dependencies by hand."; exit 1; \
	fi

python-tools-install: ## Install the tools in PYTHON_TOOLS
	@command -v pipx >/dev/null 2>&1 || { echo "Error: pipx is not installed."; exit 1; }
	@for t in $(PYTHON_TOOLS); do echo "pipx install $$t"; pipx install --force "$$t" || exit 1; done
