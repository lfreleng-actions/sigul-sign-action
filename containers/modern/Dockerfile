# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

# Pin for the 'modern' Sigul client: sigul 1.4 on Fedora, built by
# lfreleng-actions/sigul-docker-k8s, for the containerised signing
# infrastructure deployed from that repository's Helm charts.
# linux/amd64 and linux/arm64.
#
# This file is never built. The action reads the image reference from
# the FROM line at run time, and Dependabot's docker ecosystem keeps
# the tag and digest current (.github/dependabot.yml). The testing
# workflow runs the container-side scripts inside whatever this pins,
# so a bump is exercised before it can reach a caller.
FROM ghcr.io/lfreleng-actions/sigul-docker-k8s/client:v2.13.1@sha256:02cfa051ff1de3cb7ce595fcf997ed7bddc20588e83c06713b5b153d4a8a7d94
