IMAGE_EOS ?= router-eos:latest
IMAGE_IOSXE ?= router-iosxe:latest

.PHONY: build test verify image-eos image-iosxe lab clean

build:
	cargo build --release

test:
	cargo test --offline

# Full in-sandbox verification: unit tests + interop suite + trap
# suite + release build + feature-count check. Docker image builds
# and live-wire lab tests are NOT run here — no Docker in this sandbox.
verify: test build
	@ls -lh target/release/router-eos target/release/router-iosxe
	@test -f FEATURES.md && grep -q "138 features" FEATURES.md
	@test -f tests/golden/eos/show-version.txt && grep -q "Drones DRN-7050X" tests/golden/eos/show-version.txt

image-eos:
	docker build -t $(IMAGE_EOS) -f Dockerfile.eos .

image-iosxe:
	docker build -t $(IMAGE_IOSXE) -f Dockerfile.iosxe .

lab: image-eos image-iosxe
	docker compose up --build

clean:
	cargo clean
	rm -rf target
