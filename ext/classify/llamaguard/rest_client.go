// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package llamaguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const maxResponseBytes = 1 << 20 // 1 MiB

// restPredictor implements predictor over HTTPS for Vertex AI Dedicated Endpoints.
type restPredictor struct {
	client   *http.Client
	endpoint string // full HTTPS URL: https://{host}/v1/{endpointResource}:predict
}

func newRESTPredictor(client *http.Client, host, endpointResource string) *restPredictor {
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimSuffix(host, ":443")
	return &restPredictor{
		client:   client,
		endpoint: fmt.Sprintf("https://%s/v1/%s:predict", host, endpointResource),
	}
}

func (r *restPredictor) Predict(ctx context.Context, req *aiplatformpb.PredictRequest, opts ...gax.CallOption) (*aiplatformpb.PredictResponse, error) {
	// Build payload matching Vertex AI :predict body
	bodyBytes, err := protojson.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: marshaling REST payload: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("llamaguard: creating HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := r.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("llamaguard: executing HTTP request: %w", err)
	}
	defer httpResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("llamaguard: reading HTTP response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("llamaguard: HTTP %d (%s)", httpResp.StatusCode, http.StatusText(httpResp.StatusCode))
	}

	var jsonResp struct {
		DeployedModelID string `json:"deployedModelId"`
		Model           string `json:"model"`
		Predictions     []any  `json:"predictions"`
	}
	if err := json.Unmarshal(respBytes, &jsonResp); err != nil {
		return nil, fmt.Errorf("llamaguard: unmarshaling REST response: %w", err)
	}

	var predValues []*structpb.Value
	for _, p := range jsonResp.Predictions {
		val, err := structpb.NewValue(p)
		if err != nil {
			return nil, err
		}
		predValues = append(predValues, val)
	}

	return &aiplatformpb.PredictResponse{
		DeployedModelId: jsonResp.DeployedModelID,
		Model:           jsonResp.Model,
		Predictions:     predValues,
	}, nil
}

func (r *restPredictor) Close() error {
	r.client.CloseIdleConnections()
	return nil
}
