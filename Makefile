VERSION ?= 2.0.0-dev
PKG     := github.com/alptekinsunnetci/dns-scan
LDFLAGS := -s -w -X $(PKG)/internal/app.Version=$(VERSION)
WAILS   := go run github.com/wailsapp/wails/v2/cmd/wails@v2.17.8
DESKTOP := cmd/dns-scan-desktop
TARGETS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# Distributions without WebKitGTK 4.0 need the 4.1 tag.
ifeq ($(shell uname -s),Linux)
ifneq ($(shell pkg-config --exists webkit2gtk-4.1 2>/dev/null && echo yes),)
WAILSFLAGS := -tags webkit2_41
endif
endif

.PHONY: cli desktop frontend cross test race lint

cli:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ ./cmd/dns-scan

desktop:
	cd $(DESKTOP) && $(WAILS) build -trimpath -ldflags "$(LDFLAGS)" $(WAILSFLAGS)

frontend:
	cd $(DESKTOP)/frontend && npm ci && npm run build

cross:
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo $$t; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/dns-scan-$$os-$$arch$$ext ./cmd/dns-scan || exit 1; \
	done

test:
	go test ./internal/...

race:
	CGO_ENABLED=1 go test -race -timeout 10m ./internal/...

lint:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	go vet -composites=false ./internal/... ./cmd/dns-scan
