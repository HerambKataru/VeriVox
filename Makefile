.PHONY: build run test test-race test-hf bench scale10x serve clean docker-build docker-run

BINARY := bin/sentinel

build:
	@mkdir -p bin
	go build -trimpath -o $(BINARY) ./src/cmd/sentinel

run: build
	./$(BINARY) --calls 100000 --policy configs/default_policy.json --out-dir artifacts

test-hf: build
	./$(BINARY) --input data/hf_crestbank_sample_100.jsonl --policy configs/default_policy.json --out-dir artifacts

scale10x: build
	./$(BINARY) --calls 100000 --scale10x --policy configs/default_policy.json --out-dir artifacts

serve: build
	./$(BINARY) --calls 100000 --policy configs/default_policy.json --out-dir artifacts --serve :8080

test:
	go test -v ./tests/...

test-race:
	go test -race -v ./tests/...

bench:
	go test -bench=. -benchmem ./tests/...

docker-build:
	docker build -t yubi-voice-sentinel:latest .

docker-run: docker-build
	docker run --rm yubi-voice-sentinel:latest

clean:
	rm -rf bin artifacts
