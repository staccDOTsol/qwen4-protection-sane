# Cloudflare Pages preview

Direct Upload the contents of this directory (or its ZIP) to a new Cloudflare
Pages project. Use a preview URL first. This build is intentionally not a public
download launch. No public installer is available, and no account or token is
embedded in the site.

Release checklist: build and smoke-test each platform/architecture; sign and
notarize where applicable; publish the verified bytes; independently confirm
the SHA-256 and the URL; update that one build entry to released with verified,
sha256, and a downloads/ path. Keep unsupported targets non-downloadable.
An iPhone release needs a separate verified App Store flow; the current
manifest deliberately does not enable external iPhone install links.
