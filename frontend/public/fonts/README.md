# Fonts

Place IBM Plex woff2 files here:

```
IBMPlexSans-Regular.woff2       IBMPlexSansArabic-Regular.woff2
IBMPlexSans-Medium.woff2        IBMPlexSansArabic-SemiBold.woff2
IBMPlexSans-SemiBold.woff2      IBMPlexMono-Regular.woff2
                                IBMPlexMono-Medium.woff2
```

Download once from https://github.com/IBM/plex/releases on a connected machine
and commit them.

There is deliberately no CDN reference in this app. A webfont request that
silently fails in an air gap is a layout bug you only discover after deployment.
The UI falls back to system fonts without these, so it runs either way — it just
loses the Latin/Arabic/Mono consistency the design depends on.
