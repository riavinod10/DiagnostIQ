# DiagnostIQ AI relay

A Cloudflare Worker that gives the packaged app its **Built-in** AI without shipping an API key.
The app sends its prompt here; the Worker adds the Groq key, which is stored as a Cloudflare secret, and forwards it.

What it enforces:

- only requests carrying the app's token are served, and only `system` and `user` messages are forwarded
- the model is fixed (`openai/gpt-oss-120b`), answers are capped at 4,096 tokens and requests at 60 KB
- 8 requests a minute per IP address and 60 a minute overall; beyond that the app is told to wait or use its own key

## Deploy

```
cd relay
npx wrangler@latest login
npx wrangler@latest deploy
npx wrangler@latest secret put GROQ_API_KEY
```

`deploy` prints the Worker's address, for example `https://diagnostiq-ai.<your-subdomain>.workers.dev`.
Check it with `curl https://diagnostiq-ai.<your-subdomain>.workers.dev/health`, which should show `"key":true`.
That address goes into `common/relay.py` as `BASE`.
