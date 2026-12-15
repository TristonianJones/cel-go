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

package interpreter

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

// Async extension function support.
//
// CEL supports `types.Unknown` as a first-class value, and concurrent (async) function execution
// in CEL invokes a stub function which checks for the presence of an existing result which matches
// the function call and call arguments, or which records the 'unexecuted' function and call arguments
// for concurrent execution in a later phase if the result is `types.Unknown` and indicates the
// expression ids of the functions necessary to advance the execution.
//
// This call pattern is repeated iteratively until there are either no more functions to call or no
// progress is made toward resolving the unknowns.

// AsyncObserver provides callbacks for monitoring the lifecycle of asynchronous function calls.
//
// Implementations must be safe for concurrent use: OnCallStarted is invoked from the evaluator
// goroutine when a call is launched, while OnCallFinished is invoked from the call's own goroutine
// when it completes. The two callbacks therefore run on different goroutines, and OnCallFinished
// callbacks for distinct calls may run concurrently with each other.
type AsyncObserver interface {
	// OnCallStarted is called when an asynchronous function is first launched.
	OnCallStarted(callID int64, function, overload string, args []ref.Val)
	// OnCallFinished is called when an asynchronous function completes.
	OnCallFinished(callID int64, function, overload string, res ref.Val)
}

// AsyncCall describes a pending or completed asynchronous function call.
type AsyncCall interface {
	// CallID returns the unique identifier for this async call invocation.
	CallID() int64
	// Function returns the name of the function being called.
	Function() string
	// Overload returns the specific overload ID being invoked.
	Overload() string
}

// evalAsyncFunc is the planned Interpretable for an asynchronous function call.
type evalAsyncFunc struct {
	id       int64
	function string
	overload string
	args     []InterpretableV2
	impl     functions.AsyncOp
}

// ID implements the Interpretable interface method.
func (fn *evalAsyncFunc) ID() int64 {
	return fn.id
}

// Function returns the name of the function being invoked.
func (fn *evalAsyncFunc) Function() string {
	return fn.function
}

// OverloadID returns the overload id of the function being invoked.
func (fn *evalAsyncFunc) OverloadID() string {
	return fn.overload
}

// Args returns the argument Interpretables for the function call.
func (fn *evalAsyncFunc) Args() []InterpretableV2 {
	return fn.args
}

// Eval implements the Interpretable interface method.
func (fn *evalAsyncFunc) Eval(vars Activation) ref.Val {
	return EvalActivation(vars, fn.Exec)
}

// Exec implements the InterpretableV2 interface method.
func (fn *evalAsyncFunc) Exec(frame *ExecutionFrame) ref.Val {
	argVals := make([]ref.Val, len(fn.args))
	var unk *types.Unknown
	for i, arg := range fn.args {
		argVals[i] = arg.Exec(frame)
		if types.IsError(argVals[i]) {
			return argVals[i]
		}
		unk, _ = types.MaybeMergeUnknowns(argVals[i], unk)
	}
	if unk != nil {
		if costs := frame.CostTracker(); costs != nil {
			costs.EvalVarArgs(frame, fn.id, fn, argVals, unk)
		}
		return unk
	}
	result := frame.ComputeResult(fn.ID(), fn.Function(), fn.OverloadID(), fn.impl, argVals)
	val := labelErrNode(fn.id, result)
	if costs := frame.CostTracker(); costs != nil {
		costs.EvalVarArgs(frame, fn.id, fn, argVals, val)
	}
	return val
}

// asyncCallStateTracker manages async call states across re-evaluations of a single program.
type asyncCallStateTracker struct {
	mu sync.RWMutex
	// calls buckets call states by a composite hash of (node id, overload, string/int/double/uint/bool args).
	// A single AST node id may host many concurrently-live calls when it is evaluated inside a
	// comprehension (once per element with different arguments), so each bucket may hold more
	// than one state. The exact match within a bucket is resolved via asyncCallState.matches,
	// which applies CEL's full equality semantics to the arguments.
	calls      map[uint64][]*asyncCallState
	callsByID  map[int64]*asyncCallState
	nextCallID atomic.Int64
}

func newAsyncCallStateTracker() *asyncCallStateTracker {
	return &asyncCallStateTracker{
		calls:     make(map[uint64][]*asyncCallState),
		callsByID: make(map[int64]*asyncCallState),
	}
}

const (
	hashMarkerString  = 's'
	hashMarkerBool    = 'b'
	hashMarkerNumber  = 'n'
	hashMarkerDefault = 'x'
)

func hashString(s string) uint64 {
	var h uint64
	for i := 0; i < len(s); i++ {
		h = 31*h + uint64(s[i])
	}
	return h
}

// numericKey returns the canonical hash contribution for a CEL numeric value.
//
// Int, Uint, and Double all funnel through float64 because CEL numeric equality is
// heterogeneous and exact: any Int/Uint/Double values that compare equal convert to
// identical float64 bits. Values above 2^53 lose precision and may share a bucket,
// which is benign — findInBucket resolves it.
func numericKey(d float64) uint64 {
	if math.IsNaN(d) {
		// matches treats NaN as equal to NaN for dispatch purposes, so collapse all
		// payloads onto one quiet-NaN pattern.
		return 0x7ff8000000000000
	}
	if d == 0 {
		// Normalizes -0.0, which CEL equality treats as 0.0.
		return 0
	}
	return math.Float64bits(d)
}

func hashArg(arg ref.Val) uint64 {
	switch v := arg.(type) {
	case types.String:
		return hashMarkerString*31 + hashString(string(v))
	case types.Bool:
		if bool(v) {
			return hashMarkerBool*31 + 1
		}
		return hashMarkerBool * 31
	case types.Int:
		return hashMarkerNumber*31 + numericKey(float64(v))
	case types.Uint:
		return hashMarkerNumber*31 + numericKey(float64(v))
	case types.Double:
		return hashMarkerNumber*31 + numericKey(float64(v))
	default:
		return hashMarkerDefault
	}
}

// hashCall computes the composite bucket key for an async call.
//
// Only string, int, double, uint, and bool argument values contribute to the hash. More complex types
// rely on a richer notion of equivalence (e.g. unordered maps, proto equality, custom types)
// that a byte-level hash cannot capture safely, so they are intentionally excluded from the key
// and are instead disambiguated within the bucket by asyncCallState.matches.
func hashCall(id int64, overload string, args []ref.Val) uint64 {
	result := 31*uint64(id) + hashString(overload)
	for _, arg := range args {
		result = 31*result + hashArg(arg)
	}
	return result
}

// findInBucket returns the call state in the bucket matching the same node id and call identity,
// or nil if no match is present.
func findInBucket(bucket []*asyncCallState, id int64, function, overload string, args []ref.Val) *asyncCallState {
	for _, acs := range bucket {
		if acs.matches(id, function, overload, args) {
			return acs
		}
	}
	return nil
}

// getOrCreate returns the existing call state for the (node id, args) tuple, or registers and
// returns a new one. A newly registered call is assigned a unique callID and counted as pending.
func (t *asyncCallStateTracker) getOrCreate(id int64, function, overload string, argVals []ref.Val, impl functions.AsyncOp, gate *asyncGate) *asyncCallState {
	key := hashCall(id, overload, argVals)

	t.mu.RLock()
	acs := findInBucket(t.calls[key], id, function, overload, argVals)
	t.mu.RUnlock()
	if acs != nil {
		return acs
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	// Check again in case it was created while waiting for the lock.
	if acs := findInBucket(t.calls[key], id, function, overload, argVals); acs != nil {
		return acs
	}

	// Assign a new unique call ID for this async call.
	acs = newAsyncCallState(id, function, overload, argVals, impl)
	callID := t.nextCallID.Add(1)
	acs.callID = callID
	acs.gate = gate
	t.calls[key] = append(t.calls[key], acs)
	t.callsByID[callID] = acs
	return acs
}

func (t *asyncCallStateTracker) getByID(callID int64) *asyncCallState {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.callsByID[callID]
}

func newAsyncCallState(id int64, function, overload string, argVals []ref.Val, impl functions.AsyncOp) *asyncCallState {
	return &asyncCallState{
		id:       id,
		function: function,
		overload: overload,
		argVals:  argVals,
		impl:     impl,
	}
}

// asyncCallState tracks the result of a single async function call across multiple re-evaluations.
type asyncCallState struct {
	id       int64 // AST expression node ID where the call is defined.
	callID   int64 // Unique incremental tracking ID assigned to this call.
	function string
	overload string
	argVals  []ref.Val
	impl     functions.AsyncOp

	mu      sync.RWMutex
	started bool
	result  ref.Val

	gate *asyncGate
}

// CallID returns the unique identifier for this async call invocation.
func (acs *asyncCallState) CallID() int64 {
	return acs.callID
}

// Function returns the name of the function being called.
func (acs *asyncCallState) Function() string {
	return acs.function
}

// Overload returns the specific overload ID being invoked.
func (acs *asyncCallState) Overload() string {
	return acs.overload
}

// ResultOrUnknown returns the cached result if the call has completed, an Unknown
// with the call ID if pending, or nil if the call has not been started.
func (acs *asyncCallState) ResultOrUnknown() ref.Val {
	if acs == nil {
		return nil
	}
	acs.mu.RLock()
	defer acs.mu.RUnlock()
	return acs.result
}

// pending reports whether the call has been launched but has not completed.
func (acs *asyncCallState) pending() bool {
	acs.mu.RLock()
	defer acs.mu.RUnlock()
	return acs.started && acs.result == nil
}

// SetResult sets the completed result for an asynchronous function call.
func (acs *asyncCallState) SetResult(res ref.Val) {
	if acs == nil {
		return
	}
	acs.mu.Lock()
	defer acs.mu.Unlock()
	acs.result = res
}

// launch starts the call (subject to the launch limiter) unless it is already running or
// complete, and reports whether the call is running or complete afterwards.
//
// Admission control: when a concurrency semaphore is configured, a launch slot is reserved with a
// non-blocking send. If no slot is free the call is left unstarted and an Unknown is returned; the
// call is retried on a later re-evaluation pass once an in-flight call completes and frees a slot.
// The reservation is non-blocking on purpose — the evaluator runs on a single goroutine, and
// blocking it here while completing calls block on an undrained completion channel would deadlock.
// The slot is held by the launched goroutine and released when it exits, so the number of live
// async goroutines is bounded by the semaphore capacity.
func launch(ctx context.Context, acs *asyncCallState, observer AsyncObserver) bool {
	if acs.ResultOrUnknown() != nil || acs.pending() {
		return true
	}
	gate := acs.gate
	if !gate.TryAcquire() {
		return false
	}
	acs.mu.Lock()
	if acs.started || acs.result != nil {
		// Defensive: launches are not expected to race, but if they do, return the reserved
		// slot rather than leak it.
		acs.mu.Unlock()
		gate.Release()
		return true
	}
	acs.started = true
	acs.mu.Unlock()

	if observer != nil {
		observer.OnCallStarted(acs.callID, acs.function, acs.overload, acs.argVals)
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				acs.SetResult(types.NewErr("internal error: %v", r))
			}
			if observer != nil {
				observer.OnCallFinished(acs.callID, acs.function, acs.overload, acs.ResultOrUnknown())
			}
			gate.Complete(ctx, acs.callID)
		}()

		ch := acs.impl(ctx, acs.argVals...)
		// Early terminate with a CEL error when an implementation returns an empty channel.
		if ch == nil {
			acs.SetResult(types.NewErrFromString(
				fmt.Sprintf("function %s returned an empty channel", acs.function)))
			return
		}
		// Wait for the async computation to finish or for the context to be cancelled.
		select {
		case r, ok := <-ch:
			if !ok {
				acs.SetResult(types.NewErrFromString(
					fmt.Sprintf("function %s returned an empty channel", acs.function)))
				return
			}
			acs.SetResult(r)
		case <-ctx.Done():
			// Evaluation context cancelled before the async operation completed.
			acs.SetResult(types.WrapErr(context.Cause(ctx)))
		}
	}()
	return true
}

// matches reports whether two call states refer to the same function, overload, and arguments.
func (acs *asyncCallState) matches(id int64, function, overload string, args []ref.Val) bool {
	if acs == nil {
		return false
	}
	if acs.id != id || acs.function != function || acs.overload != overload {
		return false
	}
	if len(acs.argVals) != len(args) {
		return false
	}
	for i, v := range acs.argVals {
		otherV := args[i]
		if types.Equal(v, otherV) == types.True {
			continue
		}
		if n, ok := v.(types.Double); ok {
			// Treat NaN as equivalent for the sake of function dispatch equality.
			if otherN, ok := otherV.(types.Double); ok && math.IsNaN(float64(n)) && math.IsNaN(float64(otherN)) {
				continue
			}
		}
		return false
	}
	return true
}

// trackerShrinkThreshold is the entry count above which a released tracker's maps are reallocated
// rather than cleared in place, so the pool does not retain a large backing array indefinitely.
const trackerShrinkThreshold = 1024

// asyncCallStateTrackerPool provides a synchronized pool of asyncCallStateTrackers.
type asyncCallTrackerPool struct {
	sync.Pool
}

func (pool *asyncCallTrackerPool) create() *asyncCallStateTracker {
	return pool.Get().(*asyncCallStateTracker)
}

func (pool *asyncCallTrackerPool) release(tracker *asyncCallStateTracker) {
	if tracker == nil {
		return
	}
	tracker.mu.Lock()
	// Clearing with delete reuses the backing arrays, which is ideal for the common case but pins
	// a large allocation in the pool after a wide fan-out (e.g. an async call over a big list).
	// Past a threshold, reallocate so the high-water-mark memory is released to the GC instead of
	// being retained by the pooled tracker.
	if len(tracker.calls) > trackerShrinkThreshold || len(tracker.callsByID) > trackerShrinkThreshold {
		tracker.calls = make(map[uint64][]*asyncCallState)
		tracker.callsByID = make(map[int64]*asyncCallState)
	} else {
		for k := range tracker.calls {
			delete(tracker.calls, k)
		}
		for k := range tracker.callsByID {
			delete(tracker.callsByID, k)
		}
	}
	tracker.nextCallID.Store(0)
	tracker.mu.Unlock()
	pool.Pool.Put(tracker)
}

func newAsyncCallTrackerPool() *asyncCallTrackerPool {
	return &asyncCallTrackerPool{
		Pool: sync.Pool{
			New: func() any {
				return newAsyncCallStateTracker()
			},
		},
	}
}

var asyncCallStateTrackerPool = newAsyncCallTrackerPool()

// asyncGate coordinates async call admission control and completion signaling.
type asyncGate struct {
	semaphore   chan struct{}
	completions chan int64
	activeCalls atomic.Int32
	calls       *asyncCallStateTracker
}

func newAsyncGate(maxConcurrency int, completions chan int64) *asyncGate {
	var sem chan struct{}
	if maxConcurrency > 0 {
		sem = make(chan struct{}, maxConcurrency)
	}
	return &asyncGate{
		semaphore:   sem,
		completions: completions,
	}
}

// TryAcquire attempts to acquire a concurrency slot and increments the active calls count.
func (g *asyncGate) TryAcquire() bool {
	if g == nil {
		return true
	}
	if g.semaphore != nil {
		select {
		case g.semaphore <- struct{}{}:
		default:
			return false
		}
	}
	g.activeCalls.Add(1)
	return true
}

// Release releases a concurrency slot and decrements the active calls count (used for defensive recovery).
func (g *asyncGate) Release() {
	if g == nil {
		return
	}
	if g.semaphore != nil {
		select {
		case <-g.semaphore:
		default:
		}
	}
	g.activeCalls.Add(-1)
}

// Complete releases a concurrency slot and notifies completions.
func (g *asyncGate) Complete(ctx context.Context, callID int64) {
	if g == nil {
		return
	}
	g.Release()

	if g.completions != nil {
		// Prioritize context cancellation to prevent racy completion signals.
		if ctx.Err() != nil {
			return
		}
		select {
		case g.completions <- callID:
		case <-ctx.Done():
		}
	}
}

// ActiveCalls returns the number of active asynchronous calls.
func (g *asyncGate) ActiveCalls() int {
	if g == nil {
		return 0
	}
	return int(g.activeCalls.Load())
}

// AsyncCallKind is the kind of the UnknownRequest carried by an Unknown that is pending an
// asynchronous function call.
const AsyncCallKind types.UnknownRequestKind = "cel.async"

// AsyncCallRequest is the UnknownRequest of a pending asynchronous function call. An evaluation
// that depends on the call returns an Unknown carrying the request, labeled with the id of the
// call expression. The handler for AsyncCallKind resolves it, typically by calling Launch and
// waiting on the evaluation's completions, or by computing a result itself and calling Complete.
type AsyncCallRequest struct {
	acs      *asyncCallState
	ctx      context.Context
	observer AsyncObserver
}

func newAsyncCallRequest(acs *asyncCallState, ec *evalContext) *AsyncCallRequest {
	return &AsyncCallRequest{acs: acs, ctx: ec.ctx, observer: ec.observer}
}

// Kind implements types.UnknownRequest.
func (r *AsyncCallRequest) Kind() types.UnknownRequestKind { return AsyncCallKind }

// Key implements types.UnknownRequest: requests for the same call share a key.
func (r *AsyncCallRequest) Key() any { return r.acs }

// CallID returns the identifier of the call within its evaluation.
func (r *AsyncCallRequest) CallID() int64 { return r.acs.callID }

// Function returns the name of the function being called.
func (r *AsyncCallRequest) Function() string { return r.acs.function }

// Overload returns the overload id being invoked.
func (r *AsyncCallRequest) Overload() string { return r.acs.overload }

// Args returns a copy of the call arguments.
func (r *AsyncCallRequest) Args() []ref.Val { return append([]ref.Val(nil), r.acs.argVals...) }

// Launch starts the call on its own goroutine with the bound implementation, subject to the
// evaluation's concurrency limit, notifying the evaluation's observer and signaling the
// evaluation's completions when it finishes. It reports whether the call is running or complete;
// false means no launch slot was free and the call should be launched again after an in-flight
// call completes.
func (r *AsyncCallRequest) Launch() bool {
	return launch(r.ctx, r.acs, r.observer)
}

// Invoke runs the bound implementation on the calling goroutine and returns its result. It does
// not record the result: call Complete to do so. Invoke is for handlers that schedule calls
// themselves rather than using Launch.
func (r *AsyncCallRequest) Invoke(ctx context.Context) ref.Val {
	ch := r.acs.impl(ctx, r.acs.argVals...)
	if ch == nil {
		return types.NewErrFromString(fmt.Sprintf("function %s returned an empty channel", r.acs.function))
	}
	select {
	case res, ok := <-ch:
		if !ok {
			return types.NewErrFromString(fmt.Sprintf("function %s returned an empty channel", r.acs.function))
		}
		return res
	case <-ctx.Done():
		return types.WrapErr(context.Cause(ctx))
	}
}

// Complete records the result of the call, which the next evaluation pass reads. A call that has
// already completed keeps its first result.
func (r *AsyncCallRequest) Complete(res ref.Val) {
	if res == nil {
		return
	}
	r.acs.mu.Lock()
	defer r.acs.mu.Unlock()
	if r.acs.result == nil {
		r.acs.result = res
	}
}

// Evaluation returns the state shared by the asynchronous calls of the request's evaluation.
func (r *AsyncCallRequest) Evaluation() *AsyncEvaluation {
	return &AsyncEvaluation{gate: r.acs.gate}
}

// String implements fmt.Stringer.
func (r *AsyncCallRequest) String() string {
	return fmt.Sprintf("%s#%d", r.acs.function, r.acs.callID)
}

// AsyncEvaluation exposes the asynchronous call state of one evaluation to the handler that
// launches its calls.
type AsyncEvaluation struct {
	gate *asyncGate
}

// Completions receives the call id of each launched call as it finishes. It is nil when the
// evaluation has no completion channel.
func (e *AsyncEvaluation) Completions() <-chan int64 {
	if e == nil || e.gate == nil || e.gate.completions == nil {
		return nil
	}
	return e.gate.completions
}

// ActiveCalls returns the number of launched calls whose completions have not been received.
func (e *AsyncEvaluation) ActiveCalls() int {
	if e == nil {
		return 0
	}
	return e.gate.ActiveCalls()
}

// Call returns the call with the given call id, or nil.
func (e *AsyncEvaluation) Call(callID int64) AsyncCall {
	if e == nil || e.gate == nil || e.gate.calls == nil {
		return nil
	}
	if acs := e.gate.calls.getByID(callID); acs != nil {
		return acs
	}
	return nil
}
