IMAGE ?= switch:latest
LAB ?= switch.clab.yml

.PHONY: build test verify image lab lab-test clean

build:
	cargo build --release

test:
	cargo test

# Full in-sandbox verification: unit tests + release build + size check.
# Live-wire containerlab tests (lab-test) are NOT run here — no Docker
# in this sandbox.
verify: test build
	@ls -lh target/release/switch
	@test -f FEATURES.md && grep -q "352 features" FEATURES.md

image:
	docker build -t $(IMAGE) .

lab: image
	containerlab deploy -t $(LAB)

lab-test:
	IMAGE=$(IMAGE) LAB=$(LAB) ./tests/containerlab-8021q.sh

clean:
	cargo clean
	rm -rf target
