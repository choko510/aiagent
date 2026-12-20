# CI-only Bake targets: keep Dockerfiles, package list, tags and cache scopes
# identical to the prior sequential builds. Never push images to a registry.
group "ci" {
  targets = ["backend", "cell"]
}

target "backend" {
  context = "."
  dockerfile = "deploy/docker/Dockerfile"
  target = "runtime-base"
  args = {
    PACKAGES = "aiagent-gateways aiagent-sentinel aiagent-api aiagent-runtime"
  }
  tags = ["aiagent/all:dev"]
  secret = ["type=env,id=github_token,src=GITHUB_TOKEN"]
  output = ["type=docker"]
  cache-from = ["type=gha,scope=ci-backend-image,timeout=2m"]
  cache-to = ["type=gha,scope=ci-backend-image,mode=max,timeout=2m,ignore-error=true"]
}

target "cell" {
  context = "."
  dockerfile = "deploy/docker/Dockerfile.cell"
  tags = ["aiagent/cell:dev"]
  output = ["type=docker"]
  cache-from = ["type=gha,scope=ci-cell-image,timeout=2m"]
  cache-to = ["type=gha,scope=ci-cell-image,mode=max,timeout=2m,ignore-error=true"]
}
