#!/bin/sh
# Docker Engine only: no Compose or Buildx required.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
image=404enforcer:local
container=404enforcer

build() {
    DOCKER_BUILDKIT=0 docker build -t "$image" .
}

check_owner() {
    if docker container inspect "$container" >/dev/null 2>&1; then
        owner=$(docker inspect --format '{{index .Config.Labels "app"}}' "$container")
        if [ "$owner" != 404enforcer ]; then
            echo "Container $container already exists and is not owned by this launcher." >&2
            exit 1
        fi
    fi
}

case "${1:-up}" in
    build)
        build
        ;;
    up)
        [ -f .env ] || { echo 'Create .env with your Cloudflare credentials first.' >&2; exit 1; }
        docker info >/dev/null
        check_owner
        build
        if docker container inspect "$container" >/dev/null 2>&1; then
            docker stop "$container" >/dev/null
            docker rm "$container" >/dev/null
        fi
        docker run -d --name "$container" --label app=404enforcer \
            --restart unless-stopped --init --env-file .env \
            --read-only --tmpfs /tmp:mode=1777,size=1m \
            --cap-drop ALL --security-opt no-new-privileges:true \
            --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
            "$image"
        ;;
    dry-run)
        [ -f .env ] || { echo 'Create .env with your Cloudflare credentials first.' >&2; exit 1; }
        build
        docker run --rm --init --env-file .env \
            --read-only --tmpfs /tmp:mode=1777,size=1m \
            --cap-drop ALL --security-opt no-new-privileges:true \
            --entrypoint python "$image" enforcer.py --dry-run
        ;;
    logs)
        docker logs -f "$container"
        ;;
    stop)
        check_owner
        docker stop "$container"
        ;;
    status)
        docker ps -a --filter "name=^/${container}$"
        ;;
    *)
        echo "Usage: $0 {up|build|dry-run|logs|stop|status}" >&2
        exit 2
        ;;
esac
