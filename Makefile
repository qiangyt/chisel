VERSION=$(shell git describe --abbrev=0 --tags)
# Bare version (leading "v" stripped) so dev builds carry the same
# share.BuildVersion identity as scripts/build-all.sh release artifacts
# (`chisel --version` prints 1.12.0-wx.N, not v1.12.0-wx.N).
BUILD_VERSION=$(patsubst v%,%,$(VERSION))
BUILD=$(shell git rev-parse HEAD)
DIRBASE=./build
DIR=${DIRBASE}/${VERSION}/${BUILD}/bin

LDFLAGS=-ldflags "-s -w ${XBUILD} -buildid=${BUILD} -X github.com/jpillora/chisel/share.BuildVersion=${BUILD_VERSION}"

GOFILES=`go list ./...`
GOFILESNOTEST=`go list ./... | grep -v test`

all: test

freebsd: lint ${DIR}
	env CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-freebsd_amd64 .

linux: lint ${DIR}
	env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-linux_amd64 .

windows: lint ${DIR}
	env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-windows_amd64 .

darwin: ${DIR}
	env CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath ${LDFLAGS} ${GCFLAGS} ${ASMFLAGS} -o ${DIR}/chisel-darwin_amd64 .

docker:
	@docker build .

dep: ## Get the dependencies
	@go install github.com/boumenot/gocover-cobertura@latest
	@go mod tidy

fmt: ## Format the sources (development only; rewrites files, never part of release)
	@go fmt ${GOFILES}

vet: ## Read-only vet check
	@go vet ${GOFILESNOTEST}

lint: fmt vet ## Dev convenience: format + vet (rewrites sources; not used by release)

${DIR}:
	mkdir -p ${DIR}

test: ${DIR} ## Run unit tests
	@go test -coverprofile=${DIR}/coverage.out -race -short ${GOFILESNOTEST}
	@go tool cover -html=${DIR}/coverage.out -o ${DIR}/coverage.html
	@gocover-cobertura < ${DIR}/coverage.out > ${DIR}/coverage.xml

# Release path is read-only: no go fmt (it rewrites sources and would trip
# build-all.sh's clean-tree gate), no goreleaser, no coverage tooling. The
# full test gate lives in .github/workflows/release.yml and local scratch runs.
release: vet
	bash scripts/build-all.sh

clean:
	rm -rf ${DIRBASE}/*

.PHONY: all freebsd linux windows docker dep fmt vet lint test release clean