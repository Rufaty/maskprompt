# MaskPrompt website

Static site for [MaskPrompt](https://github.com/Rufaty/maskprompt). No build step, no dependencies.

## Files

- `index.html` - the whole site (styles and demo logic inline)
- `privacy.html` - privacy page
- `assets/mask.svg` - static logo version of the mask
- `og.png` - social share image (1200x630)

## Deploy on GitHub Pages

The root [`pages.yml`](../.github/workflows/pages.yml) workflow publishes this
directory. It runs automatically when a file in `website/` changes on `main`.

1. Create and push the public `Rufaty/maskprompt` repository.
2. In **Settings → Pages**, choose **GitHub Actions** as the publishing source.
3. Verify `maskprompt.dev` in your GitHub account settings by adding GitHub's
   requested DNS TXT record. Do this before pointing the domain at Pages.
4. In **Settings → Pages → Custom domain**, enter `maskprompt.dev` and save it.
5. At your DNS provider, add these records:

   ```text
   A      @    185.199.108.153
   A      @    185.199.109.153
   A      @    185.199.110.153
   A      @    185.199.111.153
   CNAME  www  rufaty.github.io
   ```

   IPv6 is optional: GitHub Pages also supports `AAAA` records. Do not use a
   wildcard record such as `*.maskprompt.dev`.
6. Wait for the DNS check and certificate, then enable **Enforce HTTPS**.

GitHub may take up to 24 hours to recognize DNS changes. Its
[custom-domain documentation](https://docs.github.com/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site)
is the source of truth if a provider's UI differs. Because `.dev` is HSTS
preloaded, browsers require HTTPS from the first visit; do not rely on the
domain until GitHub Pages reports that the certificate is active.
