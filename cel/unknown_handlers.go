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

package cel

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/interpreter"
)

// UnknownRequest is an item of work that makes a value unknown until an UnknownHandler resolves
// it, such as a pending asynchronous function call or content that must be classified.
type UnknownRequest = types.UnknownRequest

// UnknownKind names a kind of UnknownRequest and selects the UnknownHandler that resolves it.
type UnknownKind = types.UnknownRequestKind

// AsyncCallKind is the kind of the requests carried by unknowns that are pending asynchronous
// function calls. Programs resolve them with a default handler, which can be replaced by
// registering another handler of this kind with UnknownHandlers.
const AsyncCallKind = interpreter.AsyncCallKind

// AsyncCallRequest is the UnknownRequest of a pending asynchronous function call.
type AsyncCallRequest = interpreter.AsyncCallRequest

// UnknownHandler resolves one kind of UnknownRequest during ConcurrentEval.
//
// Functions return unknowns carrying requests when they need work done outside the evaluation.
// After each evaluation pass, ConcurrentEval gives each handler the requests of its kind from that
// pass, deduplicated by key, runs the handlers concurrently, and evaluates again once they return.
// Handlers record their results where the requesting functions read them on the next pass (the
// request itself typically points there), so the program's input never changes.
//
// A handler is registered once per program and shared by all of its evaluations, so it must be
// safe for concurrent use. Per-evaluation state belongs in the requests.
type UnknownHandler interface {
	// Kind is the kind of request this handler resolves.
	Kind() UnknownKind

	// Resolve handles every request of the handler's kind from one evaluation pass and returns
	// once the program is worth evaluating again. It reports whether it made progress: when no
	// handler makes progress, ConcurrentEval returns the unknown result.
	//
	// ctx is the context passed to ConcurrentEval. Handlers should return promptly, with
	// ctx.Err(), when it is done.
	Resolve(ctx context.Context, reqs []UnknownRequest) (progress bool, err error)
}

// UnknownHandlers registers handlers that ConcurrentEval uses to resolve unknown requests. A
// handler replaces any handler of the same kind registered before it, including the default
// handler for AsyncCallKind.
func UnknownHandlers(handlers ...UnknownHandler) ProgramOption {
	return func(p *prog) (*prog, error) {
		for _, h := range handlers {
			if h == nil {
				return nil, errors.New("UnknownHandlers: nil handler")
			}
			if p.unknownHandlers == nil {
				p.unknownHandlers = map[UnknownKind]UnknownHandler{}
			}
			p.unknownHandlers[h.Kind()] = h
		}
		return p, nil
	}
}

// unresolvedRequestsErr returns the error for an evaluation that ended with requests no handler
// could resolve. It names each unresolved kind with its number of distinct requests and is labeled
// with the id of the first expression that made one.
func unresolvedRequestsErr(unk *types.Unknown) *types.Err {
	counts := map[UnknownKind]int{}
	seen := map[UnknownKind]map[any]bool{}
	var firstID int64
	for _, id := range unk.IDs() {
		reqs, _ := unk.GetRequests(id)
		for _, r := range reqs {
			if firstID == 0 {
				firstID = id
			}
			kind, key := r.Kind(), r.Key()
			if key != nil && reflect.ValueOf(key).Comparable() {
				if seen[kind] == nil {
					seen[kind] = map[any]bool{}
				}
				if seen[kind][key] {
					continue
				}
				seen[kind][key] = true
			}
			counts[kind]++
		}
	}
	kinds := make([]UnknownKind, 0, len(counts))
	for kind := range counts {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	parts := make([]string, len(kinds))
	for i, kind := range kinds {
		parts[i] = fmt.Sprintf("%s (%d)", kind, counts[kind])
	}
	return types.NewErrWithNodeID(firstID, "unresolved unknown requests: %s", strings.Join(parts, ", ")).(*types.Err)
}

// groupRequests groups the requests that have a registered handler by kind, dropping duplicates
// (an equal, comparable key within the same kind).
func groupRequests(reqs []UnknownRequest, handlers map[UnknownKind]UnknownHandler) map[UnknownKind][]UnknownRequest {
	batches := map[UnknownKind][]UnknownRequest{}
	seen := map[UnknownKind]map[any]bool{}
	for _, req := range reqs {
		kind := req.Kind()
		if _, ok := handlers[kind]; !ok {
			continue
		}
		key := req.Key()
		if key == nil || reflect.ValueOf(key).Comparable() {
			if seen[kind] == nil {
				seen[kind] = map[any]bool{}
			}
			if seen[kind][key] {
				continue
			}
			seen[kind][key] = true
		}
		batches[kind] = append(batches[kind], req)
	}
	return batches
}

// resolveBatches runs the handler for each batch concurrently and waits for all of them. It
// reports whether any handler made progress, and joins handler errors (other than those caused
// by ctx ending, which the caller reports from ctx itself).
func resolveBatches(ctx context.Context, handlers map[UnknownKind]UnknownHandler, batches map[UnknownKind][]UnknownRequest) (bool, error) {
	kinds := make([]UnknownKind, 0, len(batches))
	for kind := range batches {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		progress bool
		errs     []error
	)
	for _, kind := range kinds {
		h, reqs := handlers[kind], batches[kind]
		wg.Go(func() {
			p, err := resolveBatch(ctx, h, reqs)
			mu.Lock()
			defer mu.Unlock()
			progress = progress || p
			if err != nil && ctx.Err() == nil {
				errs = append(errs, fmt.Errorf("%s: %w", kind, err))
			}
		})
	}
	wg.Wait()
	return progress, errors.Join(errs...)
}

// resolveBatch calls h.Resolve, converting a panic into an error.
func resolveBatch(ctx context.Context, h UnknownHandler, reqs []UnknownRequest) (progress bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			progress, err = false, fmt.Errorf("handler panic: %v", r)
		}
	}()
	return h.Resolve(ctx, reqs)
}
