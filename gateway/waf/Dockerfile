# ModSecurity + OWASP CRS 4.30.0 (vendor image, Alpine 3.24) + Alpine security updates only (F-025; as D-015).
# Nothing else changes: same nginx, ModSecurity and CRS; runs as the vendor's non-root user again.
FROM owasp/modsecurity-crs:4.30.0-nginx-alpine-202611271111@sha256:e473af8dcd3ef1ecb9ad61622c0a1dc82a61b3db7844fdd500de228244e0e25f
USER root
RUN apk upgrade --no-cache
USER nginx
