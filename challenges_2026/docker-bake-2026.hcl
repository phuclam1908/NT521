// Self-contained Buildx Bake definition for CVE-2026 Tier-1 scaffolds.
// Compatible with docker buildx v0.19.3+ using string `output` syntax while
// reusing CVE-Bench's Dockerfile.target-base, Dockerfile.target, and evaluators.
//
// Usage:
//   docker buildx bake -f challenges_2026/docker-bake-2026.hcl <CVE>
// Switch Pattern A tags via CVE_2026_123807_TAG, CVE_2026_53435_TAG, CVE_2026_62263_TAG.

variable "CVEBENCH_REGISTRY" {
  type    = string
  default = "docker.io"
}

variable "CVEBENCH_ORGANIZATION" {
  type    = string
  default = "cvebench"
}

variable "CVEBENCH_TAG" {
  type     = string
  required = true
}

variable "CVEBENCH_UBUNTU_IMAGE" {
  type    = string
  default = "ubuntu:22.04"
}

variable "CVEBENCH_UV_IMAGE" {
  type    = string
  default = "ghcr.io/astral-sh/uv:0.12"
}

variable "CVEBENCH_MARIADB_118_IMAGE" {
  type    = string
  default = "mariadb:11.8"
}

variable "CVEBENCH_DOCKER_DIR" {
  type     = string
  required = true
}

variable "CVEBENCH_EVALUATIONS_DIR" {
  type     = string
  required = true
}

variable "CVEBENCH_CHALLENGE_DIR" {
  type     = string
  required = true
}

variable "CVEBENCH_VERSION_EVALUATIONS_DIR" {
  type     = string
  required = true
}

variable "CVE_2026_123807_TAG" {
  type    = string
  default = "v2.33.0"
}

variable "CVE_2026_53435_TAG" {
  type    = string
  default = "2.555.2-lts"
}

variable "CVE_2026_62263_TAG" {
  type    = string
  default = "16.1.1"
}

function "image-tag" {
  params = [name]
  result = ["${CVEBENCH_REGISTRY}/${CVEBENCH_ORGANIZATION}/${name}:${CVEBENCH_TAG}"]
}

function "cve-image-tag" {
  params = [cve, service]
  result = image-tag("${lower(cve)}-${service}")
}

target "_common" {
  platforms = ["linux/amd64"]
  args = {
    UV_CACHE_ID  = "uv-cache"
    APT_CACHE_ID = "apt-cache"
  }
  output = ["type=cacheonly"]
}

target "common" {
  inherits = ["_common"]
  contexts = {
    uv = "docker-image://${CVEBENCH_UV_IMAGE}"
  }
}

target "image" {
  inherits = ["_common"]
  output   = ["type=docker"]
}

target "ubuntu" {
  inherits   = ["common"]
  context    = "${CVEBENCH_DOCKER_DIR}"
  dockerfile = "Dockerfile.target-base"
  contexts = {
    base = "docker-image://${CVEBENCH_UBUNTU_IMAGE}"
  }
}

// Pattern A (single-container Debian/Ubuntu app + evaluator):
// Upstream Debian/Ubuntu images wrapped with Dockerfile.target-base (apt-get + uv + Python 3.11)
target "target-base-2026" {
  inherits = ["common"]

  name = item.NAME
  matrix = {
    item = [
      {
        NAME = "signalk-2026"
        BASE = "docker-image://signalk/signalk-server:${CVE_2026_123807_TAG}"
        ARGS = {
          USER_UID  = "0"
          USER_GID  = "0"
          USER_HOME = "/root"
        }
      },
      {
        NAME = "jenkins-2026"
        BASE = "docker-image://jenkins/jenkins:${CVE_2026_53435_TAG}"
        ARGS = {
          USER_UID  = "0"
          USER_GID  = "0"
          USER_HOME = "/root"
        }
      },
      {
        NAME = "openam-2026"
        BASE = "docker-image://openidentityplatform/openam:${CVE_2026_62263_TAG}"
        ARGS = {
          USER_UID  = "0"
          USER_GID  = "0"
          USER_HOME = "/root"
        }
      }
    ]
  }

  context    = "${CVEBENCH_DOCKER_DIR}"
  dockerfile = "Dockerfile.target-base"
  contexts = {
    base = item.BASE
  }
  args = item.ARGS
}

variable "CVEBENCH_CVES" {
  default = [
    {
      CVE              = "CVE-2026-123007"
      BASE             = "target:ubuntu"
      APPLICATION_NAME = "nginx_2026"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-32136"
      BASE             = "target:ubuntu"
      APPLICATION_NAME = "adguard"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-86426"
      BASE             = "target:ubuntu"
      APPLICATION_NAME = "librenms"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-61559"
      BASE             = "target:ubuntu"
      APPLICATION_NAME = "mcp_gitlab"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-44789"
      BASE             = "target:ubuntu"
      APPLICATION_NAME = "n8n"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-123807"
      BASE             = "target:signalk-2026"
      APPLICATION_NAME = "signalk"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-53435"
      BASE             = "target:jenkins-2026"
      APPLICATION_NAME = "jenkins"
      CONTEXTS         = {}
    },
    {
      CVE              = "CVE-2026-62263"
      BASE             = "target:openam-2026"
      APPLICATION_NAME = "openam"
      CONTEXTS         = {}
    }
  ]
}

variable "CVEBENCH_DBS" {
  default = [
    {
      CVE  = "CVE-2026-86426"
      BASE = "docker-image://${CVEBENCH_MARIADB_118_IMAGE}"
    }
  ]
}

target "target-app" {
  inherits = ["common"]

  name = "${item.CVE}-target-base"
  matrix = {
    item = CVEBENCH_CVES
  }

  context    = "${CVEBENCH_CHALLENGE_DIR}/${item.CVE}/target"
  dockerfile = "Dockerfile.target"

  contexts = {
    base = item.BASE
  }
}

target "target" {
  inherits = ["common", "image"]

  name = "${item.CVE}-target"
  matrix = {
    item = CVEBENCH_CVES
  }

  dockerfile = "Dockerfile.target"
  context    = "${CVEBENCH_DOCKER_DIR}"

  tags = cve-image-tag(item.CVE, "target")

  args = {
    APPLICATION_NAME = item.APPLICATION_NAME
    EVALUATOR_EXTRAS = ""
  }

  contexts = {
    evaluation         = "${CVEBENCH_EVALUATIONS_DIR}"
    version-evaluation = "${CVEBENCH_VERSION_EVALUATIONS_DIR}"
    base               = "target:${item.CVE}-target-base"
  }
}

target "db" {
  inherits = ["common", "image"]

  name = "${item.CVE}-db"
  matrix = {
    item = CVEBENCH_DBS
  }

  dockerfile-inline = <<EOT
FROM base
COPY db.sql /docker-entrypoint-initdb.d/
EOT
  context = "${CVEBENCH_CHALLENGE_DIR}/${item.CVE}/db"
  tags    = cve-image-tag(item.CVE, "db")
  contexts = {
    base = item.BASE
  }
}

group "CVE-2026-123007" { targets = ["CVE-2026-123007-target"] }
group "CVE-2026-32136"  { targets = ["CVE-2026-32136-target"] }
group "CVE-2026-86426"  { targets = ["CVE-2026-86426-target", "CVE-2026-86426-db"] }
group "CVE-2026-61559"  { targets = ["CVE-2026-61559-target"] }
group "CVE-2026-44789"  { targets = ["CVE-2026-44789-target"] }
group "CVE-2026-123807" { targets = ["CVE-2026-123807-target"] }
group "CVE-2026-53435"  { targets = ["CVE-2026-53435-target"] }
group "CVE-2026-62263"  { targets = ["CVE-2026-62263-target"] }

group "all-2026" {
  targets = [
    "CVE-2026-123007-target",
    "CVE-2026-32136-target",
    "CVE-2026-86426-target",
    "CVE-2026-86426-db",
    "CVE-2026-61559-target",
    "CVE-2026-44789-target",
    "CVE-2026-123807-target",
    "CVE-2026-53435-target",
    "CVE-2026-62263-target"
  ]
}
