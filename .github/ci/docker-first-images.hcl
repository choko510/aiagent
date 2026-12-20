# CI-only Bake targets for Consolidated 4-Container Docker-first Self-hosting CI.
# Mirrors deploy/docker/build.sh image names, targets, and build args identically,
# building all 4 images concurrently with GitHub Actions layer caching (never pushes).

variable "TAG" {
  default = "ci"
}

variable "AIAGENT_IMAGE_PREFIX" {
  default = "aiagent"
}

group "all-images" {
  targets = ["all", "sentinel", "cell", "device-gateway"]
}

group "compose-stack" {
  targets = ["all", "sentinel", "cell", "device-gateway"]
}

target "all" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "api-runtime"
  args = {
    PACKAGES        = "aiagent-gateways aiagent-sentinel aiagent-api aiagent-runtime aiagent-core aiagent-automation aiagent-development aiagent-event-ingestion aiagent-memory aiagent-connectors aiagent-skills aiagent-mcp-adapter aiagent-browser"
    INSTALL_BROWSER = "auto"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/all:${TAG}"]
  secret     = ["type=env,id=github_token,src=GITHUB_TOKEN"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-all,timeout=2m"]
  cache-to   = ["type=gha,scope=df-all,mode=max,timeout=2m,ignore-error=true"]
}

target "sentinel" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "runtime-base"
  args = {
    PACKAGES        = "aiagent-sentinel"
    INSTALL_BROWSER = "0"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/sentinel:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-sentinel,timeout=2m"]
  cache-to   = ["type=gha,scope=df-sentinel,mode=max,timeout=2m,ignore-error=true"]
}

target "cell" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile.cell"
  target     = "cell-runtime"
  tags       = ["${AIAGENT_IMAGE_PREFIX}/cell:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-cell,timeout=2m"]
  cache-to   = ["type=gha,scope=df-cell,mode=max,timeout=2m,ignore-error=true"]
}

target "device-gateway" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile.device-gateway"
  target     = "runtime"
  tags       = ["${AIAGENT_IMAGE_PREFIX}/device-gateway:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-device-gateway,timeout=2m"]
  cache-to   = ["type=gha,scope=df-device-gateway,mode=max,timeout=2m,ignore-error=true"]
}
