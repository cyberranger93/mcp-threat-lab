# NPM Publish

This project publishes as:

```text
@cyberranger/mcp-threat-lab
```

The CLI binary is:

```bash
mcp-threat-lab
```

## Verify Before Publishing

```bash
npm run check
npm audit --audit-level=moderate
node dist/cli.js run --profile hardened --fail-on low
npm pack --dry-run
```

## Publish

```bash
npm publish --access public
```

If npm uses passkey/PIN auth instead of an authenticator app, complete the browser challenge and use the generated one-time token when prompted by the CLI.

## Trusted Publishing

Preferred future path: configure npm trusted publishing for:

- Package: `@cyberranger/mcp-threat-lab`
- GitHub owner: `cyberranger93`
- Repository: `mcp-threat-lab`
- Workflow filename: `npm-publish.yml`
- Environment: leave blank unless the workflow later uses one

Then run the `Publish Package to npm` GitHub Actions workflow after bumping the package version and tagging the release.

## Verify Public Install

```bash
npm view @cyberranger/mcp-threat-lab version
npm install -g @cyberranger/mcp-threat-lab
mcp-threat-lab --help
```
