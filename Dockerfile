# Minimal image for rootfs injection.
# Build: docker build --build-arg BINARY=sentinel-x86_64-unknown-linux-musl -t sentinel .
FROM scratch

ARG BINARY=sentinel-x86_64-unknown-linux-musl

COPY ${BINARY} /usr/local/bin/sentinel
COPY default-policy.yaml /etc/sentinel/default-policy.yaml

ENTRYPOINT ["/usr/local/bin/sentinel"]
CMD ["--policy", "/etc/sentinel/default-policy.yaml"]
