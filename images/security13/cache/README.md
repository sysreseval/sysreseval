# security13/cache/

Files dropped here by hand are used by the Dockerfile on a build host whose firewall blocks
GitHub (a room workstation with its Internet access off). All are optional; with Internet
access the build fetches what it needs.

- `yersinia` — a prebuilt `yersinia` binary (copied straight into the image), or
- `yersinia-<version>.tar.gz` — the upstream source tarball (github.com/tomac/yersinia), built
  in the `yersinia` stage instead of cloning.

If neither is here and GitHub is unreachable, the `yersinia` build is skipped (best-effort): the
image still builds, and the labs' layer-2 attacks use scapy instead. `yersinia` is never required.
