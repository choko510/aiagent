# CI-only Bake targets for Docker-first Self-hosting CI.
# Mirrors deploy/docker/build.sh (--all) image names, targets, and build args identically,
# while building all 7 images concurrently with GitHub Actions layer caching (never pushes).

variable "TAG" {
  default = "ci"
}

variable "AIAGENT_IMAGE_PREFIX" {
  default = "aiagent"
}

group "all-images" {
  targets = ["api", "runtime", "gateways", "sentinel", "migrate", "all", "cell", "device-gateway"]
}

group "compose-stack" {
  targets = ["api", "runtime", "gateways", "sentinel", "migrate", "cell", "device-gateway"]
}

target "api" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "api-runtime"
  args = {
    PACKAGES        = "aiagent-api aiagent-browser aiagent-memory aiagent-mcp-adapter aiagent-gateways"
    INSTALL_BROWSER = "0"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/api:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-api,timeout=2m"]
  cache-to   = ["type=gha,scope=df-api,mode=max,timeout=2m,ignore-error=true"]
}

target "runtime" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "runtime-base"
  args = {
    PACKAGES        = "aiagent-runtime aiagent-development aiagent-memory aiagent-skills aiagent-automation"
    INSTALL_BROWSER = "0"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/runtime:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-runtime,timeout=2m"]
  cache-to   = ["type=gha,scope=df-runtime,mode=max,timeout=2m,ignore-error=true"]
}

target "gateways" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "runtime-base"
  args = {
    PACKAGES        = "aiagent-gateways aiagent-automation aiagent-sentinel"
    INSTALL_BROWSER = "auto"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/gateways:${TAG}"]
  secret     = ["type=env,id=github_token,src=GITHUB_TOKEN"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-gateways,timeout=2m"]
  cache-to   = ["type=gha,scope=df-gateways,mode=max,timeout=2m,ignore-error=true"]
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

target "migrate" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "runtime-base"
  args = {
    PACKAGES        = "aiagent-core aiagent-automation aiagent-event-ingestion aiagent-memory aiagent-connectors"
    INSTALL_BROWSER = "0"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/migrate:${TAG}"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-migrate,timeout=2m"]
  cache-to   = ["type=gha,scope=df-migrate,mode=max,timeout=2m,ignore-error=true"]
}

target "all" {
  context    = "."
  dockerfile = "deploy/docker/Dockerfile"
  target     = "api-runtime"
  args = {
    PACKAGES        = "aiagent-gateways aiagent-sentinel aiagent-api aiagent-runtime aiagent-core"
    INSTALL_BROWSER = "auto"
  }
  tags       = ["${AIAGENT_IMAGE_PREFIX}/all:${TAG}"]
  secret     = ["type=env,id=github_token,src=GITHUB_TOKEN"]
  output     = ["type=docker"]
  cache-from = ["type=gha,scope=df-all,timeout=2m"]
  cache-to   = ["type=gha,scope=df-all,mode=max,timeout=2m,ignore-error=true"]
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
