.PHONY: build test clean

build:
	go build -o bin/moderator-agentd ./cmd/moderator-agentd
	go build -o bin/moderator-tray ./cmd/moderator-tray

test:
	go test -count=1 -v -race ./...

clean:
	rm -rf bin
