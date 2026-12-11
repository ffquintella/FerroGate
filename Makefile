.PHONY: help build test test-failover test-macos run run-cmis run-mia fmt fmt-check lint check audit deny coverage clean \
        formal formal-tamarin formal-cryptoverif docs container-image container-image-push \
        docker-repo-setup docker-repo-show mia-install mia-uninstall \
        pkg pkg-deb pkg-rpm pkg-win pkg-macos pkg-tools pkg-sdk \
        tray tray-admin check-tray-isolation icons lint-tray test-tray deny-tray pkg-deb-tray pkg-rpm-tray pkg-tray \
        pkg-deb-tray-admin pkg-rpm-tray-admin pkg-tray-admin \
        publish-sdk publish-sdk-dry-run release deploy-release

# ── Windows: run recipes under Git for Windows' POSIX shell ──────────────────
#
# Every recipe below is POSIX sh (awk, uname, grep, test, ...). A native
# Windows GNU make (winget/ezwinports, choco, ...) would otherwise hand them to
# cmd.exe and fail with "CreateProcess ... failed". Locate Git for Windows,
# make its bash the recipe shell and put its usr/bin (awk, uname, sed, ...) on
# PATH. WSL's C:\Windows\System32\bash.exe is deliberately NOT used: it runs
# in a separate Linux userland. Override with GIT_ROOT=C:/path/to/Git.
ifeq ($(OS),Windows_NT)
  # `dir`, `wildcard` and `firstword` split their argument on spaces, and the
  # default install path (C:/Program Files/Git) has one: walking it up word by
  # word yielded the bare drive "C:", which make then tried to run as the shell
  # ("CreateProcess(NULL, C: -c ...) failed"). These helpers keep a spaced path
  # one word: fg-updir walks one directory up, fg-exists tests for the file by
  # globbing it with "?" in place of each space.
  fg-empty :=
  fg-space := $(fg-empty) $(fg-empty)
  fg-sptok := @_FG_SPACE_@
  fg-enc = $(subst $(fg-space),$(fg-sptok),$1)
  fg-dec = $(subst $(fg-sptok),$(fg-space),$1)
  fg-updir = $(call fg-dec,$(patsubst %/,%,$(dir $(call fg-enc,$1))))
  fg-exists = $(wildcard $(subst $(fg-space),?,$1))

  ifndef GIT_ROOT
    # `git --exec-path` -> <root>/mingw64/libexec/git-core (or clangarm64/...).
    # No stderr redirect: `2>NUL` would create a file named NUL whenever this
    # runs under bash (e.g. from a Git Bash prompt or a sub-make).
    GIT_EXEC_PATH := $(subst \,/,$(strip $(shell git --exec-path)))
    ifneq ($(GIT_EXEC_PATH),)
      GIT_ROOT := $(call fg-updir,$(call fg-updir,$(call fg-updir,$(GIT_EXEC_PATH))))
    endif
  endif
  GIT_LOCALAPPDATA := $(subst \,/,$(LOCALAPPDATA))
  ifneq ($(GIT_ROOT),)
    GIT_SH := $(if $(call fg-exists,$(GIT_ROOT)/usr/bin/bash.exe),$(GIT_ROOT)/usr/bin/bash.exe)
  endif
  ifeq ($(GIT_SH),)
    ifneq ($(GIT_LOCALAPPDATA),)
      GIT_LOCALAPPDATA_SH := $(GIT_LOCALAPPDATA)/Programs/Git/usr/bin/bash.exe
      GIT_SH := $(if $(call fg-exists,$(GIT_LOCALAPPDATA_SH)),$(GIT_LOCALAPPDATA_SH))
    endif
  endif
  ifeq ($(GIT_SH),)
    GIT_SH := $(if $(wildcard C:/PROGRA~1/Git/usr/bin/bash.exe),C:/PROGRA~1/Git/usr/bin/bash.exe)
  endif
  ifeq ($(GIT_SH),)
    $(error Git for Windows not found: this Makefile needs its bash. Install Git (winget install Git.Git) or pass GIT_ROOT=C:/path/to/Git)
  endif
  # Exported so sub-makes ($(MAKE) ...) skip the lookup.
  export GIT_ROOT := $(call fg-updir,$(call fg-updir,$(call fg-updir,$(GIT_SH))))
  SHELL := $(GIT_SH)
  .SHELLFLAGS := -c
  export PATH := $(call fg-updir,$(GIT_SH));$(PATH)

  # ── protoc: find it even when the installer has not reached this shell ─────
  #
  # `winget install Google.Protobuf` only edits the *user* PATH, so the shell
  # that ran it — and every make started from it — still fails with "protoc not
  # found" until it is restarted. Look through PATH first, then the usual
  # package-manager locations, and export PROTOC (plus its directory on PATH)
  # for cargo build scripts (prost/tonic) and scripts/build-msi-windows.sh.
  # PROTOC=... from the environment or the command line always wins.
  #
  # The path is handed back as a Windows path (`cygpath -m`): prost-build spawns
  # it through the Win32 API, which cannot resolve an MSYS `/c/...` path.
  ifndef PROTOC
    PROTOC := $(strip $(shell p="$$(command -v protoc 2>/dev/null)"; \
      if [ -z "$$p" ]; then \
        for c in "$$LOCALAPPDATA/Microsoft/WinGet/Packages/Google.Protobuf_"*/bin/protoc.exe \
                 "$$USERPROFILE/scoop/shims/protoc.exe" \
                 "$$ProgramData/chocolatey/bin/protoc.exe" \
                 "$$ProgramFiles/protoc/bin/protoc.exe" \
                 /ucrt64/bin/protoc.exe /mingw64/bin/protoc.exe; do \
          if [ -x "$$c" ]; then p="$$c"; break; fi; \
        done; \
      fi; \
      if [ -n "$$p" ]; then cygpath -m "$$p"; fi))
  endif
  ifneq ($(PROTOC),)
    # Exported so cargo build scripts and sub-makes skip the lookup.
    export PROTOC
    export PATH := $(call fg-updir,$(PROTOC));$(PATH)
  endif
endif

# Default target: list available targets with their descriptions.
.DEFAULT_GOAL := help

help: ## List available targets
	@echo "Usage: make <target>"
	@echo
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

build: ## Build the entire workspace
	cargo build --workspace

test: ## Run all workspace tests
	cargo test --workspace --all-targets

test-failover: ## Docker behaviour tests: SRV fail-over when CMIS nodes die/hang (slow; release/on demand only)
	@command -v docker >/dev/null || { echo "ERROR: docker is required"; exit 1; }
	cargo test -p mia --test docker_failover -- --ignored --nocapture --test-threads=1

test-macos: ## Run the macOS Secure Enclave tests (needs a Mac with a Secure Enclave)
	@[ "$(UNAME_S)" = "Darwin" ] || { echo "ERROR: test-macos must run on macOS (host is $(UNAME_S))"; exit 1; }
	@echo "==> Secure Enclave credential-store tests (live hardware)."
	@echo "    Keychain persistence is skipped: it needs a codesigned binary."
	cargo test -p ferro-sep -p mia --features mia/secure-enclave

run: ## Run the ferrogate CLI (pass args with ARGS="...")
	cargo run -p ferrogate-cli --bin ferrogate -- $(ARGS)

run-cmis: ## Run the cmis service
	cargo run -p cmis

run-mia: ## Run the mia service
	cargo run -p mia

fmt: ## Format all code
	cargo fmt --all

fmt-check: ## Check formatting without modifying files
	cargo fmt --all -- --check

lint: ## Run clippy with warnings denied
	cargo clippy --workspace --all-targets -- -D warnings

# ── mia-tray (feature F18) ────────────────────────────────────────────────────
#
# The tray's GUI (tray icon, menus, windows, notifications) sits behind the
# off-by-default `gui` cargo feature of crates/mia-tray, so `make build`,
# `make lint` and `make test` never need GUI system libraries: they build, lint
# and test the tray's headless core (endpoint client, state mapping, command
# builders, wizard drafts, log follower), which is where its logic lives. These
# targets cover the GUI build. On Linux they need GTK 3 headers:
#   sudo apt-get install -y libgtk-3-dev libxdo-dev
# and the admin build (security keys over USB HID, hidapi's C hidraw backend)
# also needs `libudev-dev`.
TRAY := -p mia-tray --features mia-tray/gui
# The administrator client (F22) is a separate binary behind the `admin`
# feature, which the unprivileged tray never enables.
TRAY_ADMIN := -p mia-tray --features mia-tray/admin

tray: ## Build the mia-tray desktop companion with its GUI (release)
	cargo build --release $(TRAY) --bin mia-tray

tray-admin: ## Build the mia-tray-admin administrator client (release)
	cargo build --release $(TRAY_ADMIN) --bin mia-tray-admin

# The admin build legitimately links the shared admin client (T281: tonic,
# tokio, rustls, ferro-transport) and the security-key backends (`fido2-hid`:
# ctap-hid-fido2 and hidapi, linking libudev on Linux; `fido2-windows`:
# ferro-winwebauthn); the plain tray must link none of it.
TRAY_FORBIDDEN := tonic|ferro-transport|ferrogate-admin-client|zeroize|tokio|hyper|h2|rustls|prost|ferro-proto|ferro-crypto|ctap-hid-fido2|hidapi|libudev|libudev-sys|ferro-winwebauthn

check-tray-isolation: ## Assert the mia-tray binary links no admin or network crate (F22)
	@deps="$$(cargo tree -p mia-tray --features mia-tray/gui -e normal --prefix none)" || exit 1; \
	if echo "$$deps" | grep -E '^($(TRAY_FORBIDDEN)) v'; then \
	  echo "ERROR: the mia-tray binary links admin or network code (see above)"; exit 1; fi; \
	if [ "$(UNAME_S)" = Linux ]; then \
	  if echo "$$deps" | grep -E '^libappindicator(-sys)? v'; then \
	    echo "ERROR: the Linux tray uses libappindicator, whose absolute IconName is invisible in Pantheon Wingpanel"; exit 1; fi; \
	  if ! echo "$$deps" | grep -qE '^ksni v'; then \
	    echo "ERROR: the Linux tray must use the KSNI backend so hosts receive IconPixmap"; exit 1; fi; \
	fi; \
	admin="$$(cargo tree -p mia-tray --features mia-tray/admin -e normal --prefix none)" || exit 1; \
	if ! echo "$$admin" | grep -qE '^ferrogate-admin-client v'; then \
	  echo "ERROR: the admin build no longer shows ferrogate-admin-client: this check is blind"; exit 1; fi; \
	feats="$$(cargo tree -p mia-tray --features mia-tray/admin -e features --prefix none)" || exit 1; \
	if echo "$$feats" | grep -E 'eframe feature "persistence"'; then \
	  echo "ERROR: eframe persistence is enabled; the admin client must persist nothing"; exit 1; fi; \
	echo "mia-tray isolation OK"

icons: ## Regenerate the MIA app icons (PNG/ICNS/ICO) from crates/mia-tray/dist/icons/ferrogate-mia.svg
	scripts/gen-mia-icons.sh

lint-tray: ## Clippy the mia-tray GUI and admin builds (and mia-status-proto) with warnings denied
	cargo clippy $(TRAY) -p mia-status-proto --all-targets -- -D warnings
	cargo clippy $(TRAY_ADMIN) --all-targets -- -D warnings

test-tray: ## Test mia-tray with the GUI and admin client compiled in, plus mia-status-proto
	cargo test $(TRAY) -p mia-status-proto
	cargo test $(TRAY_ADMIN)

deny-tray: ## cargo-deny over the GUI dependency graph (deny.toml's graph is default features only)
	cargo deny --features mia-tray/gui check

check: ## Type-check the workspace
	cargo check --workspace --all-targets

audit: ## Audit dependencies for known vulnerabilities
	cargo audit

deny: ## Run cargo-deny checks
	cargo deny check

coverage: ## Generate LCOV coverage report
	cargo llvm-cov --workspace --lcov --output-path lcov.info

clean: ## Remove build artifacts
	cargo clean

docs: ## Serve the Docsify documentation site locally (PORT=3000 by default)
	./serve-docs.sh $(PORT)

# Container image. Builds a linux/amd64 runtime image that runs the `cmis`
# server as an unprivileged user and bundles the `ferrogate` operator CLI (for
# `docker exec`). Exposes /opt/ferrogate/logs as a mountable volume and exports
# the FerroGate configuration env vars. Override the tag with
# IMAGE="repo/name:tag".
# Tag the image with the workspace crate version from Cargo.toml's
# [workspace.package] section (e.g. 0.12.0).
CARGO_VERSION := $(shell awk '/^\[workspace.package\]/{p=1} p&&/^version/{gsub(/[" ]/,"",$$3); print $$3; exit}' Cargo.toml)
IMAGE ?= ferrogate:$(CARGO_VERSION)

# Host OS/arch, used by the install and packaging targets to pick OS-appropriate
# locations and binary names.
UNAME_S := $(shell uname -s)
HOST_ARCH := $(shell uname -m)

# Client assets (service definitions, env/config templates) and the daemon label.
MIA_DIST  := crates/mia/dist
MIA_LABEL := com.ferrogate.mia

container-image: ## Build the linux/amd64 ferrogate runtime image (IMAGE=tag to override)
	docker buildx build --platform linux/amd64 \
		-f docker/ferrogate.Dockerfile \
		-t $(IMAGE) \
		--load .
	@echo "Built $(IMAGE)"
	@echo "Run:  docker run --rm -v \"\$$PWD/logs:/opt/ferrogate/logs\" -e RUST_LOG=debug $(IMAGE) cmis"
	@echo "CLI:  docker exec <container> ferrogate status"

# ── Container image push ──────────────────────────────────────────────
#
# `make container-image-push` is a one-command flow: on first use it asks which
# registry to push to and which credentials to use, saves the choice OUTSIDE
# the git repo (in $(PUSH_CONFIG)), then builds and pushes. Later runs reuse
# the saved config silently. Re-run the questions any time with
# `make docker-repo-setup`; inspect with `make docker-repo-show`.
#
# The password is never written to our config — `docker login` stores it in
# docker's own credential store. Only the registry/namespace/image and
# username are saved; the version tag always tracks Cargo.toml (override
# per-push with PUSH_TAG=...).
#
# Config lives under XDG config (or ~/.config) so it survives `git clean`.
PUSH_CONFIG ?= $(or $(XDG_CONFIG_HOME),$(HOME)/.config)/ferrogate/push.env

docker-repo-setup: ## Interactively choose the push registry + credentials; saves to $(PUSH_CONFIG)
	@mkdir -p $(dir $(PUSH_CONFIG))
	@echo "==> FerroGate container image — push registry setup"
	@echo "    Saved to: $(PUSH_CONFIG)  (outside the git repo)"
	@echo "    Press Enter to accept the [default] shown for each prompt."
	@echo ""
	@printf "  Registry host[:port]  (required)              : "; read REG; \
	 printf "  Scheme (http|https)   [https]                 : "; read SCH; \
	 printf "  Namespace / project   [none]                  : "; read NS;  \
	 printf "  Image name            [ferrogate]             : "; read IMG; \
	 printf "  Registry username     [skip login]            : "; read USR; \
	 if [ -z "$$REG" ]; then echo "ERROR: registry host is required"; exit 1; fi; \
	 SCH=$${SCH:-https}; IMG=$${IMG:-ferrogate}; \
	 case "$$SCH" in http|https) ;; *) echo "ERROR: scheme must be http or https"; exit 1 ;; esac; \
	 umask 077; \
	 { echo "# FerroGate push config — generated by 'make docker-repo-setup'."; \
	   echo "# The registry password is NOT stored here; docker login keeps it."; \
	   echo "REGISTRY=$$REG"; echo "SCHEME=$$SCH"; echo "NAMESPACE=$$NS"; \
	   echo "IMAGE_NAME=$$IMG"; echo "USERNAME=$$USR"; \
	 } > $(PUSH_CONFIG); chmod 600 $(PUSH_CONFIG); \
	 echo ""; echo "==> Wrote $(PUSH_CONFIG):"; sed 's/^/    /' $(PUSH_CONFIG); echo ""; \
	 if [ -n "$$USR" ]; then \
	   echo "==> logging in to $$REG as $$USR"; \
	   docker login -u "$$USR" "$$REG" || echo "WARNING: docker login failed — retry at push time."; \
	 fi

docker-repo-show: ## Print the saved push registry config ($(PUSH_CONFIG))
	@if [ ! -f $(PUSH_CONFIG) ]; then echo "Not configured yet — run 'make docker-repo-setup'."; exit 1; fi
	@echo "==> $(PUSH_CONFIG)"; sed 's/^/    /' $(PUSH_CONFIG)

container-image-push: ## Push the image to the saved registry (asks on first use, then reuses)
	@if [ ! -f $(PUSH_CONFIG) ]; then \
		echo "No push registry configured yet — let's set one up."; echo ""; \
		$(MAKE) --no-print-directory docker-repo-setup; \
	fi
	@. $(PUSH_CONFIG); \
	 SCHEME=$${SCHEME:-https}; VTAG=$${PUSH_TAG:-$(CARGO_VERSION)}; \
	 if [ -n "$$NAMESPACE" ]; then REMOTE="$$REGISTRY/$$NAMESPACE/$$IMAGE_NAME"; \
	 else REMOTE="$$REGISTRY/$$IMAGE_NAME"; fi; \
	 if [ "$$SCHEME" = "http" ] && ! grep -q "$$REGISTRY" $$HOME/.docker/config.json 2>/dev/null; then \
	   echo "NOTE: $$REGISTRY is HTTP — it must be in /etc/docker/daemon.json \"insecure-registries\"."; \
	 fi; \
	 if ! grep -q "\"$$REGISTRY\"" "$$HOME/.docker/config.json" 2>/dev/null; then \
	   echo "==> not logged in to $$REGISTRY"; \
	   if [ -n "$$USERNAME" ]; then docker login -u "$$USERNAME" "$$REGISTRY"; else docker login "$$REGISTRY"; fi \
	     || { echo "ERROR: login to $$REGISTRY failed"; exit 1; }; \
	 fi; \
	 echo "==> building image $(IMAGE)"; \
	 $(MAKE) --no-print-directory container-image; \
	 echo "==> tagging $(IMAGE) as $$REMOTE:$$VTAG and :latest"; \
	 docker tag $(IMAGE) "$$REMOTE:$$VTAG"; \
	 docker tag $(IMAGE) "$$REMOTE:latest"; \
	 echo "==> pushing $$REMOTE:$$VTAG"; docker push "$$REMOTE:$$VTAG"; \
	 echo "==> pushing $$REMOTE:latest"; docker push "$$REMOTE:latest"; \
	 echo ""; echo "==> Push complete: $$REMOTE:$$VTAG and $$REMOTE:latest"

# Formal verification (feature: M6). Both targets degrade gracefully when the
# prover is not installed locally; CI installs both so the gate is real there.
# Per-proof wall-clock ceiling in seconds (CI sets this explicitly).
FERROGATE_FORMAL_TIMEOUT ?= 600

formal: formal-tamarin formal-cryptoverif ## Run all formal verification proofs

formal-tamarin: ## Run the Tamarin attestation proof
	@if command -v tamarin-prover >/dev/null 2>&1; then \
		echo "==> Tamarin: formal/tamarin/attestation.spthy"; \
		tamarin-prover --prove formal/tamarin/attestation.spthy; \
	else \
		echo "SKIP: tamarin-prover not on PATH (see formal/README.md to install)"; \
	fi

formal-cryptoverif: ## Run the CryptoVerif hybrid AKE proof
	@if command -v cryptoverif >/dev/null 2>&1; then \
		echo "==> CryptoVerif: formal/cryptoverif/hybrid_ake.cv"; \
		cryptoverif formal/cryptoverif/hybrid_ake.cv; \
	else \
		echo "SKIP: cryptoverif not on PATH (see formal/README.md to install)"; \
	fi

# ── Local install ─────────────────────────────────────────────────────────────
#
# `make mia-install` compiles the `mia` Machine Identity Agent in release mode,
# installs the stripped binary to an OS-appropriate location, AND registers the
# OS service so it runs as a daemon:
#
#   macOS : /usr/local/bin/mia  + launchd job at
#           /Library/LaunchDaemons/com.ferrogate.mia.plist (bootstrapped+started)
#   Linux : /usr/local/bin/mia  + systemd unit /etc/systemd/system/mia.service
#           (daemon-reload + enable --now)
#   Windows : $(PREFIX)\mia.exe (binary only; the full installer is built by
#           `make pkg-win`). PREFIX defaults to
#           %LOCALAPPDATA%\Programs\FerroGate; run under MSYS2/Git-Bash.
#
# Override the binary location with PREFIX=... (e.g. PREFIX=$$HOME/.local for a
# user-only Unix install). The privileged steps (binary into a non-writable dir,
# service registration) run via sudo when not already root.
ifneq (,$(filter MINGW% MSYS% CYGWIN% Windows%,$(UNAME_S)))
  MIA_OS  := windows
  PREFIX  ?= $(LOCALAPPDATA)/Programs/FerroGate
  BINDIR  := $(PREFIX)
  MIA_BIN := mia.exe
else ifeq ($(UNAME_S),Darwin)
  MIA_OS    := macos
  PREFIX    ?= /usr/local
  BINDIR    := $(PREFIX)/bin
  MIA_BIN   := mia
  # macOS service-account groups conventionally carry a leading underscore.
  MIA_GROUP := _ferrogate
else
  MIA_OS    := linux
  PREFIX    ?= /usr/local
  BINDIR    := $(PREFIX)/bin
  MIA_BIN   := mia
  MIA_GROUP := ferrogate
endif

mia-install: ## Compile mia in release mode, install it, and register the OS service (PREFIX=... to override)
	@command -v protoc >/dev/null 2>&1 || { \
	  echo "ERROR: protoc not found — the build needs the Protocol Buffers compiler."; \
	  echo "  Linux:   sudo apt-get install -y protobuf-compiler"; \
	  echo "  macOS:   brew install protobuf"; \
	  echo "  Windows: scoop install protobuf   (or set PROTOC=path\\to\\protoc.exe)"; \
	  exit 1; }
	@# Build as the invoking user even under `sudo make`, so target/ never becomes root-owned.
	@# Use && so strip only runs on a successful build (a failed build must surface its own error).
	@if [ "$$(id -u)" -eq 0 ] && [ -n "$$SUDO_USER" ]; then \
	  echo "==> building as $$SUDO_USER (keeping target/ user-owned)"; \
	  sudo -u "$$SUDO_USER" cargo build --release -p mia --bin mia \
	    && sudo -u "$$SUDO_USER" strip target/release/$(MIA_BIN); \
	else \
	  cargo build --release -p mia --bin mia \
	    && strip target/release/$(MIA_BIN); \
	fi
ifeq ($(MIA_OS),windows)
	@mkdir -p "$(BINDIR)"
	@cp -f target/release/$(MIA_BIN) "$(BINDIR)/$(MIA_BIN)"
	@echo "==> installed mia to $(BINDIR)/$(MIA_BIN)"
	@echo "    Add $(BINDIR) to your PATH if it isn't already."
	@echo "    For a full Windows installer (adds mia to the system PATH), run 'make pkg-win'."
else
	@if [ -w "$(BINDIR)" ] || { [ ! -e "$(BINDIR)" ] && [ -w "$(PREFIX)" ]; }; then \
	  install -d -m 0755 "$(BINDIR)"; \
	  install -m 0755 target/release/$(MIA_BIN) "$(BINDIR)/$(MIA_BIN)"; \
	else \
	  echo "==> $(BINDIR) not writable; installing with sudo"; \
	  sudo install -d -m 0755 "$(BINDIR)"; \
	  sudo install -m 0755 target/release/$(MIA_BIN) "$(BINDIR)/$(MIA_BIN)"; \
	fi
	@echo "==> installed mia to $(BINDIR)/$(MIA_BIN)"
endif
ifeq ($(MIA_OS),macos)
	@echo "==> registering launchd daemon $(MIA_LABEL)"
	@SUDO=$$( [ "$$(id -u)" -eq 0 ] && echo "" || echo sudo ); \
	  DEST=/Library/LaunchDaemons/$(MIA_LABEL).plist; \
	  GID=$$( $$SUDO ./scripts/ferrogate-group.sh $(MIA_GROUP) ); \
	  $$SUDO sh -c "sed 's|<string>/usr/local/bin/mia</string>|<string>$(BINDIR)/$(MIA_BIN)</string>|' $(MIA_DIST)/$(MIA_LABEL).plist > $$DEST"; \
	  $$SUDO chmod 0644 $$DEST; \
	  $$SUDO /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:FERROGATE_HELPER_SOCKET_GID string $$GID" $$DEST 2>/dev/null \
	    || $$SUDO /usr/libexec/PlistBuddy -c "Set :EnvironmentVariables:FERROGATE_HELPER_SOCKET_GID $$GID" $$DEST; \
	  $$SUDO mkdir -p /var/log/ferrogate; \
	  $$SUDO launchctl bootout system $$DEST 2>/dev/null || true; \
	  $$SUDO launchctl bootstrap system $$DEST; \
	  $$SUDO launchctl kickstart -k system/$(MIA_LABEL); \
	  echo "==> helper socket will be owned by group $(MIA_GROUP) (gid $$GID), mode 0660"
	@echo "==> launchd job $(MIA_LABEL) loaded and started"
	@echo "    Configure it with: sudo mia setup   (writes the system TOML the daemon reads)"
	@command -v mia >/dev/null 2>&1 || echo "NOTE: $(BINDIR) is not on your PATH."
endif
ifeq ($(MIA_OS),linux)
	@echo "==> installing systemd unit mia.service"
	@SUDO=$$( [ "$$(id -u)" -eq 0 ] && echo "" || echo sudo ); \
	  $$SUDO ./scripts/ferrogate-group.sh ferrogate-operators >/dev/null; \
	  $$SUDO install -D -m 0644 crates/mia/dist/50-ferrogate-operators.rules /usr/share/polkit-1/rules.d/50-ferrogate-operators.rules; \
	  GID=$$( $$SUDO ./scripts/ferrogate-group.sh $(MIA_GROUP) ); \
	  $$SUDO sh -c "sed 's|^ExecStart=.*|ExecStart=$(BINDIR)/$(MIA_BIN)|' $(MIA_DIST)/mia.service > /etc/systemd/system/mia.service"; \
	  $$SUDO chmod 0644 /etc/systemd/system/mia.service; \
	  $$SUDO mkdir -p /etc/systemd/system/mia.service.d; \
	  printf '[Service]\nEnvironment=FERROGATE_HELPER_SOCKET_GID=%s\n# 0755 so group members can traverse /run/ferrogate to the 0660 socket.\nRuntimeDirectoryMode=0755\n' "$$GID" \
	    | $$SUDO tee /etc/systemd/system/mia.service.d/10-helper-group.conf >/dev/null; \
	  $$SUDO systemctl daemon-reload; \
	  $$SUDO systemctl enable --now mia.service \
	    || echo "   (enable failed — configure /etc/ferrogate then: sudo systemctl enable --now mia)"; \
	  echo "==> helper socket will be owned by group $(MIA_GROUP) (gid $$GID), mode 0660"; \
	  echo "==> ferrogate-operators can manage mia.service (re-login for group access)"
	@echo "==> systemd unit mia.service installed"
	@echo "    Configure it with: sudo mia setup   (writes the system TOML the daemon reads)"
	@command -v mia >/dev/null 2>&1 || echo "NOTE: $(BINDIR) is not on your PATH."
endif

# `make mia-uninstall` reverses `mia-install`: it deregisters the OS service and
# removes the installed binary. It leaves configuration, the env file, logs, and
# the socket alone (use `mia setup --clean` to remove the config). Each step
# tolerates an already-absent target, so it is safe to run repeatedly.
mia-uninstall: ## Stop/deregister the mia service and remove the installed binary (PREFIX=... to override)
ifeq ($(MIA_OS),windows)
	@rm -f "$(BINDIR)/$(MIA_BIN)" && echo "==> removed $(BINDIR)/$(MIA_BIN)" || true
	@echo "    The Windows installer (make pkg-win) ships its own uninstaller (Add/Remove Programs)."
else ifeq ($(MIA_OS),macos)
	@echo "==> deregistering launchd daemon $(MIA_LABEL)"
	@SUDO=$$( [ "$$(id -u)" -eq 0 ] && echo "" || echo sudo ); \
	  $$SUDO launchctl bootout system /Library/LaunchDaemons/$(MIA_LABEL).plist 2>/dev/null || true; \
	  $$SUDO rm -f /Library/LaunchDaemons/$(MIA_LABEL).plist; \
	  $$SUDO rm -f "$(BINDIR)/$(MIA_BIN)"
	@echo "==> removed launchd job and $(BINDIR)/$(MIA_BIN)"
	@echo "    Config, logs, the socket and the machine key (host-key.bin, svid-seed.bin) are left in place:"
	@echo "    CMIS has pinned the key, so a reinstall must find it ('sudo mia setup --clean' drops only the config)."
else
	@echo "==> deregistering systemd unit mia.service"
	@SUDO=$$( [ "$$(id -u)" -eq 0 ] && echo "" || echo sudo ); \
	  $$SUDO systemctl disable --now mia.service 2>/dev/null || true; \
	  $$SUDO rm -f /etc/systemd/system/mia.service; \
	  $$SUDO rm -rf /etc/systemd/system/mia.service.d; \
	  $$SUDO rm -f /usr/share/polkit-1/rules.d/50-ferrogate-operators.rules; \
	  $$SUDO systemctl daemon-reload 2>/dev/null || true; \
	  $$SUDO rm -f "$(BINDIR)/$(MIA_BIN)"
	@echo "==> removed systemd unit and $(BINDIR)/$(MIA_BIN)"
	@echo "    Config, logs, and the socket are left in place (run 'sudo mia setup --clean' to drop the config)."
endif

# ── Client packaging: rpm / deb / msi / pkg ───────────────────────────────────
#
# Builds OS installer packages for the FerroGate *client* — the `mia` Machine
# Identity Agent. Each format uses the dedicated packaging tool and reads its
# metadata from `crates/mia/Cargo.toml` (deb/rpm/msi) plus the assets in
# `crates/mia/dist/`:
#
#   make pkg-deb   -> .deb           (cargo-deb,          Debian/Ubuntu)
#   make pkg-rpm   -> .rpm           (cargo-generate-rpm, Fedora/RHEL/SUSE)
#   make pkg-win   -> .msi + .nupkg  (msitools/wixl + NuGet, in a container)
#   make pkg-macos -> .pkg           (pkgbuild/productbuild, macOS; run ON macOS)
#   make pkg       -> every format valid for the current host
#   make pkg-tools -> install the Linux packaging tools (deb/rpm)
#
# DEB/RPM must be built on Linux (the release binary links the Linux TPM ESAPI
# stack); the .pkg must be built on macOS. The Windows MSI + NuGet package are
# cross-built in a linux/amd64 container (cargo-xwin → x86_64-pc-windows-msvc),
# so `make pkg-win` runs on any host with Docker. Outputs land under
# target/debian, target/generate-rpm, target/wix, target/nuget, target/macos.
PKG_CRATE := mia
# RPM/DEB ship for amd64 only; mia links the x86_64 Linux TPM ESAPI stack.
RPM_ARCH  := x86_64

# Optional extra cargo features compiled into the packaged mia binary
# (space- or comma-separated). Empty by default so release packages ship the
# production build. Example:
#
#   make pkg-rpm MIA_FEATURES=virtual-tpm
#
# bundles the in-process software virtual TPM (INSECURE, dev/test only — see
# docs/mia.md "Attestation backend"). The daemon still uses it only when
# `attestation.backend = "virtual-tpm"` is set.
MIA_FEATURES ?=
CARGO_FEATURE_FLAG := $(if $(strip $(MIA_FEATURES)),--features $(MIA_FEATURES),)

# The mia-tray desktop companion (feature F18) ships inside the Debian .deb,
# macOS .pkg (LaunchAgent login item), and Windows MSI (Startup entry). The RPM
# remains split because it is also used on headless server distributions.
# MIA_TRAY=0 builds the macOS and Windows packages without it.
MIA_TRAY  ?= 1
TRAY_DIST := crates/mia-tray/dist
# The administrator client (F22, `mia-tray-admin`) is optional: separate Linux
# packages (`pkg-deb-tray-admin`, `pkg-rpm-tray-admin`), a macOS app-bundle
# binary and an MSI feature that is off by default. MIA_TRAY_ADMIN=0 builds
# the Windows packages without it (it also needs MIA_TRAY != 0).
MIA_TRAY_ADMIN ?= 1
# The macOS .pkg ships the admin client by default; MIA_TRAY_ADMIN_MACOS=0
# leaves it out (it also needs MIA_TRAY != 0). The MSI feature is off by default.
MIA_TRAY_ADMIN_MACOS ?= 1

pkg-tools: ## Install the Linux packaging tools (cargo-deb, cargo-generate-rpm)
	cargo install --locked cargo-deb cargo-generate-rpm
	@echo "NOTE: 'make pkg-win' builds the Windows MSI + NuGet package natively on Windows (needs the WiX Toolset)"
	@echo "      and in a linux/amd64 container elsewhere (needs only Docker)."
	@echo "NOTE: the macOS .pkg builds on macOS ('make pkg-macos')."

pkg-deb: ## Build the mia + system tray .deb package (Linux; needs cargo-deb + GTK 3 headers)
	@command -v cargo-deb >/dev/null 2>&1 || { echo "ERROR: cargo-deb not found — run 'make pkg-tools'"; exit 1; }
	cargo build --release -p $(PKG_CRATE) --bin $(PKG_CRATE) $(CARGO_FEATURE_FLAG)
	cargo build --release $(TRAY) --bin mia-tray
	strip target/release/$(PKG_CRATE) target/release/mia-tray
	cargo deb -p $(PKG_CRATE) --no-build --no-strip
	./scripts/check-deb-package.sh target/debian/ferrogate-mia_$(CARGO_VERSION)-1_amd64.deb
	@echo "==> .deb written under target/debian/"

pkg-deb-tray: ## Compatibility alias: the tray is included in the ferrogate-mia .deb
	@echo "NOTE: the Debian tray is now included in ferrogate-mia; building the combined package."
	$(MAKE) --no-print-directory pkg-deb

pkg-rpm-tray: ## Build the opt-in ferrogate-mia-tray .rpm (Linux/x86_64; cargo-generate-rpm + GTK 3 headers)
ifeq ($(UNAME_S)/$(HOST_ARCH),Linux/x86_64)
	@command -v cargo-generate-rpm >/dev/null 2>&1 || { echo "ERROR: cargo-generate-rpm not found — run 'make pkg-tools'"; exit 1; }
	cargo build --release $(TRAY) --bin mia-tray
	strip target/release/mia-tray
	cargo generate-rpm -p crates/mia-tray -a $(RPM_ARCH)
	@echo "==> ferrogate-mia-tray $(RPM_ARCH) .rpm written under target/generate-rpm/"
else
	@echo "ERROR: pkg-rpm-tray needs a Linux/x86_64 host (host is $(UNAME_S)/$(HOST_ARCH)); the"
	@echo "       containerised scripts/build-rpm-amd64.sh builds the agent only, without GTK."
	@exit 1
endif

pkg-tray: ## Build Linux packages containing the tray (combined deb + opt-in rpm)
	@case "$(UNAME_S)" in \
	  Linux) $(MAKE) --no-print-directory pkg-deb pkg-rpm-tray ;; \
	  *)     echo "Host is $(UNAME_S): the tray ships inside 'make pkg-macos' / 'make pkg-win' (MIA_TRAY=0 to omit)." ;; \
	esac

pkg-deb-tray-admin: ## Build the optional ferrogate-mia-tray-admin .deb (Linux; needs cargo-deb + GTK 3 headers)
	@command -v cargo-deb >/dev/null 2>&1 || { echo "ERROR: cargo-deb not found — run 'make pkg-tools'"; exit 1; }
	cargo build --release $(TRAY_ADMIN) --bin mia-tray-admin
	strip target/release/mia-tray-admin
	cargo deb -p mia-tray --variant tray-admin --no-build --no-strip
	./scripts/check-tray-admin-package.sh target/debian/ferrogate-mia-tray-admin_$(CARGO_VERSION)-1_amd64.deb
	@echo "==> ferrogate-mia-tray-admin .deb written under target/debian/"

pkg-rpm-tray-admin: ## Build the optional ferrogate-mia-tray-admin .rpm (Linux/x86_64; cargo-generate-rpm + GTK 3 headers)
ifeq ($(UNAME_S)/$(HOST_ARCH),Linux/x86_64)
	@command -v cargo-generate-rpm >/dev/null 2>&1 || { echo "ERROR: cargo-generate-rpm not found — run 'make pkg-tools'"; exit 1; }
	cargo build --release $(TRAY_ADMIN) --bin mia-tray-admin
	strip target/release/mia-tray-admin
	cargo generate-rpm -p crates/mia-tray -a $(RPM_ARCH) --variant tray-admin
	@echo "==> ferrogate-mia-tray-admin $(RPM_ARCH) .rpm written under target/generate-rpm/"
else
	@echo "ERROR: pkg-rpm-tray-admin needs a Linux/x86_64 host (host is $(UNAME_S)/$(HOST_ARCH))."
	@exit 1
endif

pkg-tray-admin: ## Build the optional administrator-client Linux packages (.deb + .rpm); not part of 'make pkg'
	@case "$(UNAME_S)" in \
	  Linux) $(MAKE) --no-print-directory pkg-deb-tray-admin pkg-rpm-tray-admin ;; \
	  *)     echo "Host is $(UNAME_S): the admin client ships inside 'make pkg-win' (MIA_TRAY_ADMIN=0 to omit) and 'make pkg-macos' (MIA_TRAY_ADMIN_MACOS=0 to omit)." ;; \
	esac

pkg-rpm: ## Build the mia .rpm package for x86_64/amd64 (Fedora/RHEL/SUSE)
ifeq ($(UNAME_S)/$(HOST_ARCH),Linux/x86_64)
	@command -v cargo-generate-rpm >/dev/null 2>&1 || { echo "ERROR: cargo-generate-rpm not found — run 'make pkg-tools'"; exit 1; }
	cargo build --release -p $(PKG_CRATE) --bin $(PKG_CRATE) $(CARGO_FEATURE_FLAG)
	strip target/release/$(PKG_CRATE)
	cargo generate-rpm -p crates/$(PKG_CRATE) -a $(RPM_ARCH)
	./scripts/check-rpm-package.sh target/generate-rpm/ferrogate-mia-$(CARGO_VERSION)-1.$(RPM_ARCH).rpm
	@echo "==> $(RPM_ARCH) .rpm written under target/generate-rpm/"
else
	@echo "==> host is $(UNAME_S)/$(HOST_ARCH), not Linux/x86_64; building the amd64 .rpm in a linux/amd64 container"
	MIA_FEATURES="$(MIA_FEATURES)" ./scripts/build-rpm-amd64.sh
endif

# The Windows artifacts are cross-built in a linux/amd64 container (no Windows
# host needed): an MSI (msitools/wixl, from crates/mia/wix/mia.wxs) and a
# Chocolatey/NuGet package that wraps and installs that MSI (crates/mia/nuget/).
# mia.exe is cross-compiled to x86_64-pc-windows-msvc with cargo-xwin. See
# scripts/build-msi-amd64.sh. (The legacy NSIS source in crates/mia/nsis/ is no
# longer used by this target.)
#
# Set WIN_SIGN_PFX=/path/to/codesign.pfx (plus WIN_SIGN_PASS / WIN_SIGN_TS as
# needed) to Authenticode-sign mia.exe and the MSI. Unsigned builds trip the
# helper API's default-on caller check on Windows (`helper.require_authenticode`)
# and `mia test` step 5 fails with 'untrusted-binary' — see docs/mia.md.
WIN_MSI   := target/wix/ferrogate-$(PKG_CRATE)-$(CARGO_VERSION)-x64.msi
WIN_NUPKG := target/nuget/ferrogate-$(PKG_CRATE).$(CARGO_VERSION).nupkg
#
# On a Windows host the same artifacts are built natively instead, without
# Docker (cargo + MSVC, WiX Toolset, signtool): see scripts/build-msi-windows.sh.
pkg-win: ## Build the mia Windows MSI + Chocolatey/NuGet package (native on Windows, else in a linux/amd64 container)
ifeq ($(MIA_OS),windows)
	MIA_TRAY=$(MIA_TRAY) MIA_TRAY_ADMIN=$(MIA_TRAY_ADMIN) ./scripts/build-msi-windows.sh $(CARGO_VERSION)
else
	@command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found — the Windows MSI/nupkg build runs in a linux/amd64 container"; exit 1; }
	MIA_TRAY=$(MIA_TRAY) MIA_TRAY_ADMIN=$(MIA_TRAY_ADMIN) ./scripts/build-msi-amd64.sh $(CARGO_VERSION)
endif

# macOS component+product package built with the platform's own tools (no extra
# cargo plugin). Stages a payload root, then pkgbuild → productbuild. Set
# PKG_SIGN_ID="Developer ID Installer: ..." to sign the product archive, and
# CODESIGN_ID="Developer ID Application: ..." to sign the mia binary itself —
# required for the Secure Enclave credential store (see mia.entitlements) —
# and the tray's "FerroGate MIA.app" (ad-hoc signed otherwise).
MACOS_PKG_ID   := com.ferrogate.mia
MACOS_PKG_ROOT := target/macos/pkgroot
MACOS_PKG_OUT  := target/macos/ferrogate-mia-$(CARGO_VERSION).pkg
MACOS_DIST     := crates/mia/dist
# The tray's app bundle, relative to the payload root (and so to /).
MACOS_TRAY_APP := Applications/FerroGate MIA.app
pkg-macos: ## Build the mia .pkg installer (macOS; uses pkgbuild/productbuild)
	@[ "$(UNAME_S)" = "Darwin" ] || { echo "ERROR: pkg-macos must run on macOS (host is $(UNAME_S))"; exit 1; }
	cargo build --release -p $(PKG_CRATE) --bin $(PKG_CRATE) --features secure-enclave
	strip target/release/$(PKG_CRATE)
	# Codesign the binary with the keychain entitlement, without which macOS
	# refuses to persist the Secure Enclave key that seals the X.509-SVID store
	# (mia then falls back to the fingerprint-derived machine key at runtime).
	# The entitlement is restricted: only a real Developer ID works.
	@if [ -n "$(CODESIGN_ID)" ]; then \
		echo "==> codesigning $(PKG_CRATE) with $(CODESIGN_ID)"; \
		codesign --force --options runtime --timestamp \
			--sign "$(CODESIGN_ID)" \
			--entitlements $(MACOS_DIST)/mia.entitlements \
			target/release/$(PKG_CRATE); \
	else \
		echo "NOTE: CODESIGN_ID not set — shipping an unsigned mia. The Secure Enclave"; \
		echo "      credential store will be unavailable and mia will seal its X.509-SVID"; \
		echo "      under the machine key instead. Set CODESIGN_ID=\"Developer ID Application: ...\""; \
		echo "      (and edit $(MACOS_DIST)/mia.entitlements with your team id) to enable it."; \
	fi
ifneq ($(MIA_TRAY),0)
	# The mia-tray companion (feature F18): unprivileged, no entitlements.
	# Signed below, once it sits inside its .app bundle.
	cargo build --release $(TRAY) --bin mia-tray
	strip target/release/mia-tray
ifneq ($(MIA_TRAY_ADMIN_MACOS),0)
	# The administrator client (F22): a separate unprivileged program with its
	# own link graph, built apart from the tray so features never unify. It
	# goes beside mia-tray in the bundle and is signed like it (below).
	cargo build --release $(TRAY_ADMIN) --bin mia-tray-admin
	strip target/release/mia-tray-admin
endif
endif
	rm -rf $(MACOS_PKG_ROOT)
	install -d -m 0755 $(MACOS_PKG_ROOT)/usr/local/bin
	install -d -m 0755 $(MACOS_PKG_ROOT)/usr/local/share/ferrogate
	install -d -m 0755 $(MACOS_PKG_ROOT)/Library/LaunchDaemons
	install -m 0755 target/release/$(PKG_CRATE) $(MACOS_PKG_ROOT)/usr/local/bin/$(PKG_CRATE)
	# The uninstaller keeps the configuration and the machine identity unless
	# given --purge (see the script).
	install -m 0755 $(MACOS_DIST)/macos/mia-uninstall $(MACOS_PKG_ROOT)/usr/local/bin/mia-uninstall
	# The default configs ship as templates, NOT into /etc/ferrogate or
	# /Library/Application Support/FerroGate: a payload file there would
	# overwrite the operator's mia.env / mia.toml on every upgrade, and a
	# payload directory there would make the package receipt own the
	# directory holding host-key.bin, so receipt-driven removal would delete
	# the machine identity CMIS has pinned. postinstall copies each template
	# only where no file exists yet.
	install -m 0644 $(MACOS_DIST)/mia.env $(MACOS_PKG_ROOT)/usr/local/share/ferrogate/mia.env.default
	install -m 0644 $(MACOS_DIST)/mia.toml $(MACOS_PKG_ROOT)/usr/local/share/ferrogate/mia.toml.default
	install -m 0644 $(MACOS_DIST)/com.ferrogate.mia.plist $(MACOS_PKG_ROOT)/Library/LaunchDaemons/$(MACOS_PKG_ID).plist
ifneq ($(MIA_TRAY),0)
	# The tray as an app bundle in /Applications (Finder, Launchpad, Login
	# Items show it by name), a /usr/local/bin/mia-tray symlink for the shell,
	# and its per-user login item; the postinstall script creates the
	# ferrogate-status group, adds the console user and starts the tray in
	# that user's session.
	install -d -m 0755 "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/MacOS"
	install -d -m 0755 "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/Resources"
	install -m 0644 $(TRAY_DIST)/icons/ferrogate-mia.icns "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/Resources/ferrogate-mia.icns"
	install -m 0755 target/release/mia-tray "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/MacOS/mia-tray"
ifneq ($(MIA_TRAY_ADMIN_MACOS),0)
	install -m 0755 target/release/mia-tray-admin "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/MacOS/mia-tray-admin"
	# A second executable in the bundle is not covered by the bundle signature
	# alone: sign it with the same identity and options, before the bundle.
	codesign --force --options runtime \
		$(if $(CODESIGN_ID),--timestamp --sign "$(CODESIGN_ID)",--sign -) \
		"$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/MacOS/mia-tray-admin"
endif
	sed 's/@VERSION@/$(CARGO_VERSION)/g' $(TRAY_DIST)/macos/Info.plist > "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/Info.plist"
	chmod 0644 "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/Info.plist"
	plutil -lint "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/Info.plist"
	printf 'APPL????' > "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/PkgInfo"
	# Sign the whole bundle (seals Info.plist); without CODESIGN_ID sign it
	# ad hoc so the bundle's signature still matches its contents.
	codesign --force --options runtime \
		$(if $(CODESIGN_ID),--timestamp --sign "$(CODESIGN_ID)",--sign -) \
		"$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)"
	codesign --verify --strict --verbose=1 "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)"
ifneq ($(MIA_TRAY_ADMIN_MACOS),0)
	codesign --verify --strict --verbose=1 "$(MACOS_PKG_ROOT)/$(MACOS_TRAY_APP)/Contents/MacOS/mia-tray-admin"
endif
	ln -s "/$(MACOS_TRAY_APP)/Contents/MacOS/mia-tray" $(MACOS_PKG_ROOT)/usr/local/bin/mia-tray
	install -d -m 0755 $(MACOS_PKG_ROOT)/Library/LaunchAgents
	install -m 0644 $(TRAY_DIST)/com.ferrogate.mia-tray.plist $(MACOS_PKG_ROOT)/Library/LaunchAgents/com.ferrogate.mia-tray.plist
endif
	# pkgbuild marks bundles relocatable by default: the installer would then
	# "upgrade" a copy of the app found elsewhere instead of /Applications,
	# leaving the LaunchAgent pointing at nothing. Pin every bundle in place
	# (newer pkgbuild omits the key rather than writing true, hence Add || Set).
	pkgbuild --analyze --root $(MACOS_PKG_ROOT) target/macos/components.plist
	@set -e; i=0; while /usr/libexec/PlistBuddy -c "Print :$$i" target/macos/components.plist >/dev/null 2>&1; do \
		/usr/libexec/PlistBuddy -c "Add :$$i:BundleIsRelocatable bool false" target/macos/components.plist 2>/dev/null \
			|| /usr/libexec/PlistBuddy -c "Set :$$i:BundleIsRelocatable false" target/macos/components.plist; \
		i=$$((i + 1)); \
	done
	pkgbuild --root $(MACOS_PKG_ROOT) \
		--component-plist target/macos/components.plist \
		--scripts $(MACOS_DIST)/macos-scripts \
		--identifier $(MACOS_PKG_ID) \
		--version $(CARGO_VERSION) \
		--install-location / \
		target/macos/$(PKG_CRATE)-component.pkg
	productbuild --package target/macos/$(PKG_CRATE)-component.pkg \
		$(if $(PKG_SIGN_ID),--sign "$(PKG_SIGN_ID)",) \
		$(MACOS_PKG_OUT)
	@rm -f target/macos/$(PKG_CRATE)-component.pkg target/macos/components.plist
	@echo "==> .pkg written to $(MACOS_PKG_OUT)"

pkg: ## Build every client package valid for this host (deb+rpm/Linux, msi+nupkg/Windows, pkg/macOS)
	@case "$(UNAME_S)" in \
	  Linux)  $(MAKE) --no-print-directory pkg-deb pkg-rpm; \
	          echo "NOTE: build the Windows MSI/nupkg with 'make pkg-win' (containerized) and the .pkg on macOS ('make pkg-macos')." ;; \
	  Darwin) $(MAKE) --no-print-directory pkg-macos; \
	          echo "NOTE: build the .deb/.rpm on Linux ('make pkg') and the Windows MSI/nupkg with 'make pkg-win' (containerized)." ;; \
	  *)      echo "Host is $(UNAME_S): building the Windows MSI + NuGet package with 'make pkg-win'."; \
	          $(MAKE) --no-print-directory pkg-win ;; \
	esac

# ── Integration SDK + release bundle ──────────────────────────────────────────
#
# `make pkg-sdk` bundles the relying-party / verifier-side crates into a
# self-contained Cargo workspace tarball (ferrogate-sdk-rust-<version>.tgz) that
# a third party can drop in and `cargo build`. See scripts/pack-sdk.sh.
#
# `make publish-sdk` publishes the same crate set to the `ferrogate` Cargo
# registry (Cloudsmith), so a third party can `cargo add ferrogate-sdk-rust`
# instead of vendoring the tarball. It needs CARGO_REGISTRIES_FERROGATE_TOKEN in
# the environment — never a committed file. `make publish-sdk-dry-run` packages
# and verifies the same crates without uploading and without a token.
#
# `make release` produces the artifacts published to a GitHub Release: the mia
# .deb, the mia .rpm, and the SDK .tgz. It is the entry point the release
# workflow (.github/workflows/release.yml) runs on a `releases/*` tag. On Linux
# it builds all three; off Linux it builds only the SDK (deb/rpm need a Linux
# host) and says so. The workflow publishes the SDK crates in a separate job
# (`make publish-sdk`) once the release artifacts are up.
#
# `make deploy-release` cuts the release: it creates the annotated
# `releases/v<workspace-version>` tag and pushes it to origin, which is what
# triggers the Release workflow (the workflow then checks the tag out and runs
# `make release` to build + publish the artifacts). Bump the workspace version
# and commit first; this target only tags and pushes.
pkg-sdk: ## Build the ferrogate-sdk-rust integration tarball (.tgz)
	bash scripts/pack-sdk.sh

publish-sdk: ## Publish the ferrogate-sdk-rust crates to the Cargo registry (needs CARGO_REGISTRIES_FERROGATE_TOKEN)
	bash scripts/publish-sdk.sh

publish-sdk-dry-run: ## Package and verify the SDK crates without uploading (no token needed)
	bash scripts/publish-sdk.sh --dry-run

release: ## Build the GitHub Release artifacts (mia .deb + .rpm + SDK .tgz)
	@case "$(UNAME_S)" in \
	  Linux) $(MAKE) --no-print-directory pkg-deb pkg-rpm pkg-sdk; \
	         echo ""; echo "==> Release artifacts:"; \
	         ls -1 target/debian/*.deb target/generate-rpm/*.rpm target/sdk/*.tgz 2>/dev/null ;; \
	  *)     echo "Host is $(UNAME_S): the .deb/.rpm must be built on Linux."; \
	         echo "Building the SDK tarball only."; \
	         $(MAKE) --no-print-directory pkg-sdk ;; \
	esac

deploy-release: ## Tag releases/v<workspace-version> and push it to trigger the Release workflow
	@VERSION="$(CARGO_VERSION)"; TAG="releases/v$$VERSION"; \
	if [ -z "$$VERSION" ]; then \
	  echo "error: could not read the workspace version from Cargo.toml." >&2; exit 1; \
	fi; \
	if [ -n "$$(git status --porcelain)" ]; then \
	  echo "error: working tree is dirty; commit the version bump before tagging." >&2; exit 1; \
	fi; \
	if git rev-parse -q --verify "refs/tags/$$TAG" >/dev/null 2>&1; then \
	  echo "error: tag $$TAG already exists (bump the workspace version first)." >&2; exit 1; \
	fi; \
	echo "==> Tagging $$TAG at $$(git rev-parse --short HEAD) and pushing to origin"; \
	echo "    (this triggers .github/workflows/release.yml, which runs 'make release')"; \
	git tag -a "$$TAG" -m "Release v$$VERSION"; \
	git push origin "$$TAG"
