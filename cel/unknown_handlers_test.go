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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

type lookupRequest struct {
	kind UnknownKind
	key  string
}

func (r lookupRequest) Kind() UnknownKind { return r.kind }
func (r lookupRequest) Key() any          { return r.key }

// lookupHandler answers lookup requests from a fixed table and records each batch it receives.
// The program's lookup function reads answers from the handler's store, so results resolved in
// one pass are visible to the next without changing the program's input.
type lookupHandler struct {
	kind    UnknownKind
	table   map[string]bool
	err     error
	delay   time.Duration
	mu      sync.Mutex
	store   map[string]bool
	batches [][]string
	ctxVal  any
}

func newLookupHandler(kind UnknownKind, table map[string]bool) *lookupHandler {
	return &lookupHandler{kind: kind, table: table, store: map[string]bool{}}
}

func (h *lookupHandler) Kind() UnknownKind { return h.kind }

func (h *lookupHandler) Resolve(ctx context.Context, reqs []UnknownRequest) (bool, error) {
	if h.delay > 0 {
		select {
		case <-time.After(h.delay):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ctxVal = ctx.Value(ctxKey{})
	var keys []string
	progress := false
	for _, r := range reqs {
		key := r.Key().(string)
		keys = append(keys, key)
		if v, ok := h.table[key]; ok {
			if _, done := h.store[key]; !done {
				h.store[key] = v
				progress = true
			}
		}
	}
	slices.Sort(keys)
	h.batches = append(h.batches, keys)
	return progress, h.err
}

func (h *lookupHandler) lookup(key string) ref.Val {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v, ok := h.store[key]; ok {
		return types.Bool(v)
	}
	return types.NewUnknownRequest(0, lookupRequest{kind: h.kind, key: key})
}

type ctxKey struct{}

func lookupEnv(t *testing.T, handlers ...*lookupHandler) *Env {
	t.Helper()
	opts := []EnvOption{Variable("x", IntType)}
	for _, h := range handlers {
		h := h
		opts = append(opts, Function(string(h.kind),
			Overload(string(h.kind)+"_string", []*Type{StringType}, BoolType,
				UnaryBinding(func(arg ref.Val) ref.Val { return h.lookup(string(arg.(types.String))) }))))
	}
	env, err := NewEnv(opts...)
	if err != nil {
		t.Fatalf("NewEnv() failed: %v", err)
	}
	return env
}

func concurrentEval(t *testing.T, ctx context.Context, env *Env, expr string, input any, opts ...ProgramOption) EvalResult {
	t.Helper()
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
	}
	prg, err := env.Program(ast, opts...)
	if err != nil {
		t.Fatalf("Program(%q) failed: %v", expr, err)
	}
	return <-prg.ConcurrentEval(ctx, input)
}

func TestUnknownHandlersResolveOneBatchPerPass(t *testing.T) {
	a := newLookupHandler("a", map[string]bool{"k1": true, "k2": false, "k3": true})
	b := newLookupHandler("b", map[string]bool{"j1": true})
	env := lookupEnv(t, a, b)
	// The first pass needs k1, k2, and j1 (k1 twice); k3 is needed only once k2 is known.
	res := concurrentEval(t, context.Background(), env,
		`(a('k1') && a('k1') && b('j1') && a('k2')) || a('k3')`, NoVars(), UnknownHandlers(a, b))
	if res.Err != nil || res.Val != types.True {
		t.Fatalf("ConcurrentEval() = %v, %v; want true", res.Val, res.Err)
	}
	if !slices.EqualFunc(a.batches, [][]string{{"k1", "k2", "k3"}}, slices.Equal) {
		t.Errorf("a batches = %v; want one deduplicated batch [k1 k2 k3]", a.batches)
	}
	if !slices.EqualFunc(b.batches, [][]string{{"j1"}}, slices.Equal) {
		t.Errorf("b batches = %v; want [[j1]]", b.batches)
	}
}

func TestUnknownHandlersPassesCallerContext(t *testing.T) {
	h := newLookupHandler("a", map[string]bool{"k": true})
	ctx := context.WithValue(context.Background(), ctxKey{}, "request-scoped")
	res := concurrentEval(t, ctx, lookupEnv(t, h), `a('k')`, NoVars(), UnknownHandlers(h))
	if res.Err != nil || res.Val != types.True || h.ctxVal != "request-scoped" {
		t.Errorf("ConcurrentEval() = %v, %v, handler saw ctx value %v; want true and the caller's value", res.Val, res.Err, h.ctxVal)
	}
}

// wantUnresolved checks that an evaluation which could not resolve its requests failed with an
// error naming the unresolved kinds.
func wantUnresolved(t *testing.T, res EvalResult, kinds ...string) {
	t.Helper()
	if res.Err == nil || !types.IsError(res.Val) {
		t.Fatalf("ConcurrentEval() = %v, %v; want an unresolved-request error", res.Val, res.Err)
	}
	msg := res.Err.Error()
	if !strings.Contains(msg, "unresolved") {
		t.Errorf("error %q does not report unresolved requests", msg)
	}
	for _, k := range kinds {
		if !strings.Contains(msg, k) {
			t.Errorf("error %q does not name kind %q", msg, k)
		}
	}
}

func TestUnknownHandlersStopWithoutProgress(t *testing.T) {
	h := newLookupHandler("a", map[string]bool{})
	res := concurrentEval(t, context.Background(), lookupEnv(t, h), `a('missing') || a('missing') || a('other')`, NoVars(), UnknownHandlers(h))
	// Duplicate requests are counted once.
	wantUnresolved(t, res, "a (2)")
	if len(h.batches) != 1 {
		t.Errorf("handler ran %d passes; want 1", len(h.batches))
	}
}

func TestUnknownHandlersUnhandledKindsAreUnresolved(t *testing.T) {
	a := newLookupHandler("a", map[string]bool{"k": true})
	b := newLookupHandler("b", map[string]bool{"j": true})
	res := concurrentEval(t, context.Background(), lookupEnv(t, a, b), `a('k') && b('j')`, NoVars(), UnknownHandlers(a))
	wantUnresolved(t, res, "b")
	if strings.Contains(res.Err.Error(), "a (") {
		t.Errorf("error %q names the resolved kind a", res.Err)
	}
}

func TestUnknownHandlersKeepAttributeUnknowns(t *testing.T) {
	// Partial evaluation unknowns carry no requests, so they are returned rather than failing.
	h := newLookupHandler("a", map[string]bool{"k": true})
	env := lookupEnv(t, h)
	pv, err := PartialVars(map[string]any{}, AttributePattern("x"))
	if err != nil {
		t.Fatal(err)
	}
	res := concurrentEval(t, context.Background(), env, `a('k') && x > 0`, pv,
		UnknownHandlers(h), EvalOptions(OptPartialEval))
	unk, ok := res.Val.(*types.Unknown)
	if res.Err != nil || !ok || unk.HasRequests() {
		t.Errorf("ConcurrentEval() = %v, %v; want the attribute unknown for x", res.Val, res.Err)
	}
}

func TestUnknownHandlersErrors(t *testing.T) {
	h := newLookupHandler("a", map[string]bool{"k": true})
	h.err = errors.New("backend unavailable")
	res := concurrentEval(t, context.Background(), lookupEnv(t, h), `a('k')`, NoVars(), UnknownHandlers(h))
	if res.Err == nil || !strings.Contains(res.Err.Error(), "backend unavailable") || !types.IsUnknown(res.Val) {
		t.Errorf("ConcurrentEval() = %v, %v; want the unknown and the handler error", res.Val, res.Err)
	}
}

func TestUnknownHandlersCancellation(t *testing.T) {
	h := newLookupHandler("a", map[string]bool{"k": true})
	h.delay = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res := concurrentEval(t, ctx, lookupEnv(t, h), `a('k')`, NoVars(), UnknownHandlers(h))
	if !errors.Is(res.Err, context.DeadlineExceeded) || !types.IsUnknown(res.Val) {
		t.Errorf("ConcurrentEval() = %v, %v; want the unknown and the deadline error", res.Val, res.Err)
	}
}

func TestUnknownHandlersLaterRegistrationReplaces(t *testing.T) {
	first := newLookupHandler("a", map[string]bool{})
	second := newLookupHandler("a", map[string]bool{"k": true})
	env := lookupEnv(t, second)
	res := concurrentEval(t, context.Background(), env, `a('k')`, NoVars(), UnknownHandlers(first), UnknownHandlers(second))
	if res.Err != nil || res.Val != types.True || len(first.batches) != 0 {
		t.Errorf("ConcurrentEval() = %v, %v, first handler batches %v; want true from the second handler", res.Val, res.Err, first.batches)
	}
	if _, err := env.Program(mustCompile(t, env, `a('k')`), UnknownHandlers(nil)); err == nil {
		t.Error("UnknownHandlers(nil) succeeded; want an error")
	}
}

func TestUnknownHandlersEvalIsSinglePass(t *testing.T) {
	h := newLookupHandler("a", map[string]bool{"k": true})
	env := lookupEnv(t, h)
	prg, err := env.Program(mustCompile(t, env, `a('k')`), UnknownHandlers(h))
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := prg.Eval(NoVars())
	if err != nil || !types.IsUnknown(out) || len(h.batches) != 0 {
		t.Errorf("Eval() = %v, %v with %d handler passes; want the unknown without resolving", out, err, len(h.batches))
	}
}

// asyncAddOne declares async_add_one(int) -> int, counting its invocations.
func asyncAddOne(calls *atomic.Int32) EnvOption {
	return Function("async_add_one",
		Overload("async_add_one_int", []*Type{IntType}, IntType,
			AsyncBinding(func(_ context.Context, args ...ref.Val) ref.Val {
				calls.Add(1)
				return args[0].(types.Int) + 1
			})))
}

func TestAsyncCallsCarryRequests(t *testing.T) {
	var calls atomic.Int32
	env, err := NewEnv(asyncAddOne(&calls))
	if err != nil {
		t.Fatal(err)
	}
	// A handler that resolves nothing sees the pending calls as requests, and the evaluation then
	// fails because they remain unresolved.
	stall := &recordingAsyncHandler{}
	res := concurrentEval(t, context.Background(), env, `async_add_one(1) + async_add_one(2)`, NoVars(), UnknownHandlers(stall))
	wantUnresolved(t, res, string(AsyncCallKind)+" (2)")
	if !slices.Equal(stall.functions, []string{"async_add_one", "async_add_one"}) || calls.Load() != 0 {
		t.Errorf("handler saw %v with %d calls run; want two pending, unlaunched calls", stall.functions, calls.Load())
	}
}

// recordingAsyncHandler replaces the default async handler: it runs each call inline (or not at
// all when stalled) and records the arguments it saw.
type recordingAsyncHandler struct {
	resolve   bool
	mu        sync.Mutex
	seen      []string
	functions []string
}

func (h *recordingAsyncHandler) Kind() UnknownKind { return AsyncCallKind }

func (h *recordingAsyncHandler) Resolve(ctx context.Context, reqs []UnknownRequest) (bool, error) {
	if !h.resolve {
		for _, r := range reqs {
			ar, ok := r.(*AsyncCallRequest)
			if !ok || r.Kind() != AsyncCallKind {
				return false, fmt.Errorf("request %v is not an *AsyncCallRequest of kind %q", r, AsyncCallKind)
			}
			h.functions = append(h.functions, ar.Function())
		}
		return false, nil
	}
	for _, r := range reqs {
		ar := r.(*AsyncCallRequest)
		h.mu.Lock()
		h.seen = append(h.seen, fmt.Sprint(ar.Args()[0]))
		h.mu.Unlock()
		ar.Complete(ar.Invoke(ctx))
	}
	return len(reqs) > 0, nil
}

func TestAsyncHandlerCanBeReplaced(t *testing.T) {
	var calls atomic.Int32
	env, err := NewEnv(asyncAddOne(&calls))
	if err != nil {
		t.Fatal(err)
	}
	h := &recordingAsyncHandler{resolve: true}
	res := concurrentEval(t, context.Background(), env,
		`[1, 2, 1].map(x, async_add_one(x)) == [2, 3, 2]`, NoVars(), UnknownHandlers(h))
	if res.Err != nil || res.Val != types.True {
		t.Fatalf("ConcurrentEval() = %v, %v; want true", res.Val, res.Err)
	}
	slices.Sort(h.seen)
	if !slices.Equal(h.seen, []string{"1", "2"}) || calls.Load() != 2 {
		t.Errorf("handler saw %v with %d calls; want each distinct call once", h.seen, calls.Load())
	}
}

func TestAsyncAndOtherHandlersTogether(t *testing.T) {
	var calls atomic.Int32
	h := newLookupHandler("a", map[string]bool{"k": true})
	env, err := lookupEnv(t, h).Extend(asyncAddOne(&calls))
	if err != nil {
		t.Fatal(err)
	}
	// The default async handler and a custom handler resolve their requests in the same passes.
	res := concurrentEval(t, context.Background(), env, `a('k') && async_add_one(1) == 2`, NoVars(), UnknownHandlers(h))
	if res.Err != nil || res.Val != types.True || calls.Load() != 1 {
		t.Errorf("ConcurrentEval() = %v, %v with %d async calls; want true with one call", res.Val, res.Err, calls.Load())
	}
}

func mustCompile(t *testing.T, env *Env, expr string) *Ast {
	t.Helper()
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		t.Fatalf("Compile(%q) failed: %v", expr, iss.Err())
	}
	return ast
}

// sliceKeyRequest has a key that cannot be compared, so it is never deduplicated.
type sliceKeyRequest []string

func (r sliceKeyRequest) Kind() UnknownKind { return "test.slice" }
func (r sliceKeyRequest) Key() any          { return []string(r) }

func TestUnresolvedRequestsErr(t *testing.T) {
	unk := types.MergeUnknowns(
		types.NewUnknownRequest(7, sliceKeyRequest{"x"}, sliceKeyRequest{"x"}, lookupRequest{kind: "b", key: "k"}),
		types.NewUnknownRequest(3, lookupRequest{kind: "b", key: "k"}, lookupRequest{kind: "a", key: "k"}),
	)
	err := unresolvedRequestsErr(unk)
	if got, want := err.Error(), "unresolved unknown requests: a (1), b (1), test.slice (2)"; got != want {
		t.Errorf("unresolvedRequestsErr() = %q; want %q", got, want)
	}
	if err.NodeID() != 3 {
		t.Errorf("NodeID() = %d; want the first expression id with a request, 3", err.NodeID())
	}
}
