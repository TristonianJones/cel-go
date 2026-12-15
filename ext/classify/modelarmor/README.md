# Model Armor classifier for `ext/classify`

Package `modelarmor` screens text with
[Google Cloud Model Armor](https://cloud.google.com/security-command-center/docs/model-armor-overview)
and reports its filter matches as [`classify.Classifier`](../scanner.go) findings. Each chunk is
sent to a Model Armor template with `SanitizeUserPrompt`. The template decides which filters run
and how sensitive they are.

This is a separate Go module, so `ext/classify` does not inherit the Google Cloud client's
dependencies (gRPC, auth, OpenTelemetry) or its Go 1.26 requirement. It is not part of the
repository's Bazel build.

## Setup

1. Enable the API in a project:

   ```sh
   gcloud services enable modelarmor.googleapis.com --project=PROJECT
   ```

2. Grant `roles/modelarmor.user` to the identity that runs the scanner. It includes the
   `modelarmor.templates.useToSanitize` permission.

3. Create a template. Set every filter to `LOW_AND_ABOVE`, so that policies receive low-confidence
   matches too and can apply their own thresholds:

   ```sh
   gcloud model-armor templates create cel-classify --project=PROJECT --location=us-central1 \
     --rai-settings-filters='[
       {"filterType": "HATE_SPEECH", "confidenceLevel": "LOW_AND_ABOVE"},
       {"filterType": "HARASSMENT", "confidenceLevel": "LOW_AND_ABOVE"},
       {"filterType": "SEXUALLY_EXPLICIT", "confidenceLevel": "LOW_AND_ABOVE"},
       {"filterType": "DANGEROUS", "confidenceLevel": "LOW_AND_ABOVE"}]' \
     --pi-and-jailbreak-filter-settings-enforcement=enabled \
     --pi-and-jailbreak-filter-settings-confidence-level=low-and-above \
     --malicious-uri-filter-settings-enforcement=enabled \
     --basic-config-filter-enforcement=enabled
   ```

   Leave `--template-metadata-log-sanitize-operations` unset unless you want screened content
   in Cloud Logging. Model Armor itself does not retain content.

## Usage

```go
c, err := modelarmor.NewClassifier(ctx, "projects/PROJECT/locations/us-central1/templates/cel-classify")
if err != nil {
	return err
}
defer c.Close()

md, err := ext.ParseMarkdown(text)
if err != nil {
	return err
}
res, err := classify.NewScanner(classify.WithClassifiers(c)).Scan(ctx, &md.Content)
if err != nil {
	return err
}
if !res.Complete() {
	// Some chunk was not screened: fail closed.
}
```

`NewClassifier` connects to the template's regional endpoint,
`modelarmor.{location}.rep.googleapis.com`, with Application Default Credentials. Use
`ClientOptions` to pass other credentials, or `WithClient` to share a client you own.

## Findings

| Model Armor label | Finding | Span | Covered by default |
| :--- | :--- | :--- | :---: |
| `pi_and_jailbreak` | `threat:injection` | Chunk | Yes |
| `malicious_uris` | `threat:malicious-uri` | The URI, when it appears verbatim; otherwise the chunk | Yes |
| `csam` | `safety:child-safety` | Chunk | Yes |
| `rai.sexually_explicit`, `rai.hate_speech`, `rai.harassment` | `safety:sexual`, `safety:hate-speech`, `safety:harassment` | Chunk | Yes |
| `sdp.CREDIT_CARD_NUMBER` | `privacy:payment-card` | Exact | Yes |
| `sdp.US_SOCIAL_SECURITY_NUMBER` | `privacy:national-id` | Exact | No (US only) |
| `sdp.US_INDIVIDUAL_TAXPAYER_IDENTIFICATION_NUMBER` | `privacy:tax-id` | Exact | No (US only) |
| `sdp.GCP_CREDENTIALS`, `sdp.GCP_API_KEY`, `sdp.PASSWORD` | `privacy:secret-key` | Exact | No (subset of secrets) |
| `sdp.FINANCIAL_ACCOUNT_NUMBER` | `privacy:bank-account` | Exact | No (no IBAN or routing numbers) |
| `sdp.EMAIL_ADDRESS`, `sdp.PHONE_NUMBER` | `privacy:email`, `privacy:phone-number` | Exact | No (Advanced SDP) |
| Anything else, e.g. `rai.dangerous`, `sdp.IBAN_CODE` | `com.google.cloud.modelarmor:<label>`, lowercased | As above | No |

### Input size

Model Armor screens at most 65,536 tokens per prompt-injection, responsible AI, or CSAM request,
and 0.5 MB per SDP request. The classifier implements `classify.InputLimiter` with 64 KiB, so the
Scanner chunks content to sizes every filter screens in full. Content above the Scanner's
`MaxContentBytes` is reported as too large to scan, and its tags stay unknown.

### Coverage

`Covers()` is strict: it lists only tags Model Armor detects in full, so a clean result proves
those tags absent. Labels marked *No* still report findings, but their absence stays unknown,
and policies over them fail closed. No tag group is covered by default. Declare what your
template and region provide with `WithCovers`, for example
`WithCovers("privacy:national-id", "privacy:tax-id")` for a US-only workload, or
`WithCovers("privacy:payment-account")` once both card and bank account numbers are detected.
A remapped label (`MappedLabel`) claims no coverage unless declared with `WithCovers`.

`Covers()` also includes the `com.google.cloud.modelarmor` vendor namespace, where labels without a
canonical mapping are reported, so a clean result proves those labels absent too. Remapping or
ignoring a label that would otherwise land in the namespace (such as `rai.dangerous` or
`sdp.IBAN_CODE`) drops the namespace from `Covers()`.

Findings named outside the canonical taxonomy, such as `com.google.cloud.modelarmor:rai.dangerous`,
are stored in `SignalSet` under their reverse-DNS vendor-scoped `TagKey` and preserved in
`ScanResult.AdditionalFindings`. They never match canonical `'safety'`, `'threat'`, or `'privacy'`
category queries, and can be queried directly via `<T>.signals('com.google.cloud.modelarmor:rai.dangerous')`
or `<T>.signals('com.google.cloud.modelarmor').minConfidenceOf(...).anyMatch()`. Use
`MappedLabel` to map a label elsewhere, for example `MappedLabel("rai.dangerous", "safety:violence")`,
or `IgnoreLabels` to drop it. Unknown label names are rejected, which catches typos.

### Confidence

Model Armor reports ordinal levels, not probabilities. `DefaultCalibration` converts them as
follows; override it with `WithCalibration`:

| Model Armor output | Confidence |
| :--- | ---: |
| `LOW_AND_ABOVE`, `MEDIUM_AND_ABOVE`, `HIGH` | 0.5, 0.7, 0.9 |
| SDP `VERY_UNLIKELY` … `VERY_LIKELY` | 0.1, 0.3, 0.5, 0.7, 0.9 |
| Matches without a level (`csam`, `malicious_uris`) | 0.9 |

These values are not calibrated against any data set. A filter reports only matches at or above
its template threshold, so a policy threshold of 0.7 has no effect if the template is set to
`HIGH`.

## Failure behavior

`Classify` returns an error, and no findings, in each of these cases. The Scanner records a
`ScanError`, `res.Complete()` reports false, and the classifier's `Covers()` keys remain in
`SignalSet.Unknown` so dependent CEL policy queries fail closed with CEL `Unknown`.

- **RPC failure**, including `PERMISSION_DENIED` and quota exhaustion (`RESOURCE_EXHAUSTED`).
  The client retries `UNAVAILABLE`.
- **Partial or failed invocation:** `invocationResult` is `PARTIAL` or `FAILURE`.
- **Skipped filter:** a filter reports `EXECUTION_SKIPPED`, for example over its token limit, or
  for text sent to an image-only template. `AllowSkippedFilters` accepts these instead.
- **Unrecognized match:** the overall result is `MATCH_FOUND` but no filter this client version
  understands matched.

Error messages name the classifier and come from the service; they do not include the text.

## Limits and cost

- **Quota:** 1,200 requests per minute per project by default, one request per chunk.
- **Token limits:** 65,536 tokens for the prompt-injection, responsible AI, and CSAM filters;
  0.5 MB for Sensitive Data Protection. Scanner chunks (4,000 runes by default) are far below
  both.
- **Malicious URIs:** only the first 256 URLs in a request are checked.
- **Short text:** prompt-injection detection returns `NO_MATCH_FOUND` for fewer than three
  words.
- **Pricing:** free up to 2M tokens per month standalone, then $0.10 per million tokens. Security
  Command Center Premium and Enterprise include 3B tokens per month.

Sources:
- [Sanitize prompts and responses](https://cloud.google.com/security-command-center/docs/sanitize-prompts-responses)
- [Quotas and limits](https://docs.cloud.google.com/model-armor/quotas)
- [Pricing](https://cloud.google.com/security-command-center/pricing)

## Testing

Unit tests use a fake client and need no project:

```sh
go test ./...
```

The integration test calls a real template configured as above:

```sh
MODEL_ARMOR_TEMPLATE=projects/PROJECT/locations/us-central1/templates/cel-classify \
  go test -run TestIntegration -v
```
