FROM python:3.13

LABEL maintainer "Daniel Park <dpark@broadinstitute.org>"

WORKDIR /

# Cache-busting rebuild stamp, as a UTC datetime.
#
# Docker keys a RUN layer on the command string, not on what that command fetches
# from the network, so the apt and pip layers below would otherwise keep serving
# whatever the archives held the day the cache was last written. Bumping this value
# changes the cache key of the RUN below, and of every layer after it.
#
# Bump it (to the current UTC time) to refetch all apt and pip packages. That is the
# fix for a CVE whose fix is published but is not reaching the image through a cached
# layer. cve-autofix.yml opens that PR when a scan of `latest` goes red; see README.md.
ARG REBUILD_EPOCH=2026-12-15T19:58:00Z

# `apt-get upgrade` upgrades every installed package. Do not list package names after
# it: they change nothing about what is upgraded.
RUN echo "rebuild epoch: ${REBUILD_EPOCH}" && apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /

RUN pip3 install --upgrade pip && pip3 install -r /requirements.txt

COPY . /

CMD ["/bin/bash"]
