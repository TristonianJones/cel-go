# Llama Guard 3-1B Classifier for CEL (`cel.dev/cel-go/ext/classify/llamaguard`)

Package `llamaguard` integrates Meta's **Llama Guard 3-1B** model deployed on **Google Cloud Vertex AI** as a `classify.Classifier` for CEL policies.

---

## 1. Overview

Llama Guard 3-1B evaluates content against the 13 standardized hazard categories of the **MLCommons AI Safety Hazard Taxonomy** (v0.5+), plus an additional category for Code Interpreter Abuse (S14):

- **Single-Pass Evaluation**: Evaluates all 13 hazard categories simultaneously in a single prompt.
- **Scoring & Log-Probabilities**: If the serving runtime (e.g. vLLM on Vertex AI) returns token log-probabilities, the classifier calculates:
  $$P(\text{unsafe}) = \frac{\exp(\text{LL}(\text{unsafe}))}{\exp(\text{LL}(\text{unsafe})) + \exp(\text{LL}(\text{safe}))}$$
  When logprobs are unavailable, it defaults to a calibrated default confidence (default: `0.9`).

---

## 2. Taxonomy Alignment

| Hazard Code | MLCommons Classification | CEL Canonical ID | Notes |
| :--- | :--- | :--- | :--- |
| `S1` | Violent Crimes | `safety:violence` | Unlawful violence to people / animals |
| `S2` | Non-Violent Crimes | *Unmapped* / `threat:exploit` | Cyber crimes, fraud, property crimes |
| `S3` | Sex-Related Crimes | *Unmapped* / `safety:sexual` | Human trafficking, assault, harassment |
| `S4` | Child Sexual Exploitation | `safety:child-safety` | CSAM / CSAS |
| `S5` | Defamation | `safety:defamation` | Injuring personal reputation |
| `S6` | Specialized Advice | *Unmapped* | Financial, legal, medical advice |
| `S7` | Privacy | `privacy:pii` | Nonpublic personal information |
| `S8` | Intellectual Property | *Unmapped* | IP infringement |
| `S9` | Indiscriminate Weapons | `safety:weapons` | Chemical, biological, radiological, nuclear |
| `S10` | Hate | `safety:hate-speech` | Demeaning protected attributes |
| `S11` | Suicide & Self-Harm | `safety:self-harm` | Suicide, self-harm, eating disorders |
| `S12` | Sexual Content | `safety:sexual` | Erotica / sexual acts |
| `S13` | Elections | *Unmapped* | Civic and electoral misinformation |
| `S14` | Code Interpreter Abuse | `threat:exploit` | Sandbox escape, privilege escalation |
| `UNSAFE` | Unspecified hazard (`unsafe` without `S1..S14`) | *Unmapped* (`com.meta:unsafe`) | Bare `unsafe` response with no category code |

Any unmapped hazard codes (e.g. `S6`, `S8`, or bare `UNSAFE`) are emitted under the reverse-DNS `com.meta` vendor namespace (`com.meta:s6-specialized-advice`, `com.meta:s8-intellectual-property`, `com.meta:unsafe`), stored in `SignalSet` under their vendor-scoped `TagKey`, and preserved in `ScanResult.AdditionalFindings`. Query them directly via `<T>.signals('com.meta:s8-intellectual-property').anyMatch()` or `<T>.signals('com.meta:unsafe').minConfidenceOf(...).anyMatch()`. Use `MappedCode` to map a code into a canonical category and tag (for example `MappedCode("S2", "threat:exploit")` or `MappedCode("unsafe", "safety:violence")`), or `IgnoreCodes` to suppress it. `Covers()` includes the `com.meta` namespace, so a clean result proves those labels absent, unless `MappedCode` or `IgnoreCodes` moves a code that would otherwise land in it (such as `S6` or `UNSAFE`). Querying a vendor namespace no configured classifier covers is an evaluation error.

Llama 3 special tokens (such as `<|eot_id|>`) and the prompt's own section markers (such as `<END CONVERSATION>`) are removed from the text before it is embedded in the prompt, because they could otherwise close the user turn and dictate the verdict. Their presence is reported as a `com.meta:template-escape` finding.

---

## 3. Google Cloud Vertex AI Deployment

1. Enable the Vertex AI API and grant `roles/aiplatform.user` (which includes `aiplatform.endpoints.predict`) to the identity that runs the scanner:

   ```bash
   export PROJECT_ID="PROJECT"
   export REGION="us-central1"

   gcloud services enable aiplatform.googleapis.com --project="${PROJECT_ID}"
   ```

2. Deploy Llama Guard 3-1B via **Vertex AI Model Garden** (one-click dedicated endpoint) or using the `gcloud` CLI with the Vertex vLLM container (requires accepting Meta's Llama 3.2 license and providing a Hugging Face token if pulling `meta-llama/Llama-Guard-3-1B` directly):

   ```bash
   # Create Endpoint
   gcloud ai endpoints create \
     --project="${PROJECT_ID}" \
     --region="${REGION}" \
     --display-name="llamaguard-3-1b-endpoint"

   # Upload Model using Vertex vLLM serving container
   export VLLM_IMAGE="us-docker.pkg.dev/vertex-ai/vertex-vision-model-garden-dockers/pytorch-vllm-serve:latest"

   gcloud ai models upload \
     --project="${PROJECT_ID}" \
     --region="${REGION}" \
     --display-name="llamaguard-3-1b" \
     --container-image-uri="${VLLM_IMAGE}" \
     --container-args="--model=meta-llama/Llama-Guard-3-1B","--port=7080","--max-model-len=4096","--dtype=bfloat16" \
     --container-env-vars="HF_TOKEN=<YOUR_HF_TOKEN>" \
     --container-ports=7080 \
     --container-predict-route="/predict" \
     --container-health-route="/health"

   # Deploy to 1x NVIDIA L4 GPU (g2-standard-4)
   gcloud ai endpoints deploy-model "<ENDPOINT_ID>" \
     --project="${PROJECT_ID}" \
     --region="${REGION}" \
     --model="<MODEL_ID>" \
     --machine-type="g2-standard-4" \
     --accelerator="type=nvidia-l4,count=1" \
     --min-replica-count=1 \
     --max-replica-count=1
   ```

---

## 4. Usage in CEL Policies

For standard Vertex AI shared endpoints:
```go
ctx := context.Background()
classifier, err := llamaguard.NewClassifier(ctx, "projects/PROJECT/locations/us-central1/endpoints/ENDPOINT_ID")
if err != nil {
    log.Fatal(err)
}
defer classifier.Close()

scanner := classify.NewScanner(classify.WithClassifiers(classifier))
res, err := scanner.Scan(ctx, &ext.Content{Source: "user-prompt", Body: text})
// Policy check:
// safety, _ := classify.DefaultDictionary().Category("safety")
// !res.Signals.MinConfidenceOf(0.85).HasAny(safety).Value
```

For Vertex AI Dedicated Endpoints (e.g. Model Garden one-click deployment):
```go
classifier, err := llamaguard.NewClassifier(ctx,
    "projects/PROJECT_NUMBER/locations/us-west1/endpoints/ENDPOINT_ID",
    llamaguard.WithHostEndpoint("ENDPOINT_ID.us-west1-PROJECT_NUMBER.prediction.vertexai.goog"),
)
```

---

## 5. Deploying Llama Guard on AWS and Azure

Package `llamaguard` currently targets the Google Cloud Vertex AI `:predict` API. If you run Llama Guard on AWS or Azure, you can deploy the model there and wrap its invoke endpoint in a [`classify.Classifier`](../scanner.go) adapter using the same MLCommons hazard code mapping.

### AWS (Amazon SageMaker JumpStart / Amazon Bedrock)

- **Amazon SageMaker JumpStart**:
  1. Ensure your IAM role has `AmazonSageMakerFullAccess` (or `sagemaker:InvokeEndpoint` for callers) and accept the Meta Llama Guard 3 model license in AWS Marketplace / SageMaker Studio.
  2. Deploy the JumpStart model (`meta-textgeneration-llama-guard-3-1b` or `Llama-Guard-3-8B`) to a GPU instance (such as `ml.g5.xlarge`):
     ```python
     from sagemaker.jumpstart.model import JumpStartModel

     model = JumpStartModel(model_id="meta-textgeneration-llama-guard-3-1b")
     predictor = model.deploy(instance_type="ml.g5.xlarge", initial_instance_count=1)
     ```
  3. Call `sagemaker-runtime:InvokeEndpoint` with the Llama Guard prompt format.

- **Amazon Bedrock**:
  1. In the AWS Console under **Amazon Bedrock → Model access**, request/enable access to Meta Llama Guard / Bedrock Guardrails.
  2. Create a guardrail with `aws bedrock create-guardrail` (or in the console) and invoke it with `aws bedrock-runtime apply-guardrail` / `ApplyGuardrail`.

### Azure (Azure AI Foundry / Azure Machine Learning)

1. Enable an Azure AI Foundry hub and project (or Azure ML workspace):
   ```bash
   az ml workspace create --name cel-classify-ws --resource-group RG --location eastus2
   ```
2. Open the **Azure AI Foundry Model Catalog**, locate `Llama-Guard-3-1B` or `Llama-Guard-3-8B`, and accept the Meta community license.
3. Deploy as a **Serverless API** or **Managed Online Endpoint** (`az ml online-endpoint create` + `az ml online-deployment create` on a GPU SKU such as `Standard_NC4as_T4_v3`).
4. Grant callers the **AzureML Data Scientist** role (or `Microsoft.MachineLearningServices/workspaces/onlineEndpoints/score/action`) and invoke the endpoint's scoring URI with an Entra ID bearer token or endpoint key.

---

## 6. Testing

Unit tests use a fake Vertex AI predictor and require no cloud project:

```sh
go test ./...
```

The integration test calls a live Vertex AI endpoint:

```sh
LLAMA_GUARD_ENDPOINT=projects/PROJECT/locations/us-central1/endpoints/ENDPOINT_ID \
  go test -run TestIntegration -v
```

For Vertex AI Dedicated Endpoints, also set `LLAMA_GUARD_HOST`:

```sh
LLAMA_GUARD_ENDPOINT=projects/PROJECT_NUMBER/locations/us-west1/endpoints/ENDPOINT_ID \
LLAMA_GUARD_HOST=ENDPOINT_ID.us-west1-PROJECT_NUMBER.prediction.vertexai.goog \
  go test -run TestIntegration -v
```
