# AI Service

Verifies static scanner findings using a configurable LLM provider (`openai`, `anthropic`, `gemini`, `openai_compatible`, or `disabled`), writes student-friendly explanations, hints (for Learning Mode), and suggested fixes.

## Key Guarantees
- **Data-only boundary**: Nearby code is redacted and wrapped in `<UNTRUSTED_CODE>` delimiters; system prompt explicitly rejects prompt injections embedded in code/comments.
- **Priority & Rate-limit resilience**: Processes `critical` and `high` findings before `medium` and `low`; queues and retries with exponential backoff on HTTP 429 rate limits; enforces `MAX_LLM_CALLS_PER_SCAN`.
- **Graceful fallback**: If the LLM is unconfigured, rate-limited out, or returns invalid JSON, scanner findings remain visible in the report (`ai_status="fallback"`).
- **Never claims complete safety**: Explanations explicitly avoid claiming code is 100% safe.

## Running Tests
```bash
pytest
```
