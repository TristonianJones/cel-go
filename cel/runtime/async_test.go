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

package runtime

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"cel.dev/cel-go/cel/async"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/functions"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// asyncDouble returns an asynchronous overload which doubles its integer argument.
func asyncDouble(name string) *functions.Overload {
	return &functions.Overload{
		Operator: name,
		Async: func(_ context.Context, args ...ref.Val) <-chan ref.Val {
			ch := make(chan ref.Val, 1)
			ch <- args[0].(types.Int) * 2
			close(ch)
			return ch
		},
	}
}

// asyncBlock returns an asynchronous overload which never completes.
func asyncBlock(name string) *functions.Overload {
	return &functions.Overload{
		Operator: name,
		Async: func(context.Context, ...ref.Val) <-chan ref.Val {
			return make(chan ref.Val)
		},
	}
}

// runBubble runs a subtest in a synctest bubble. Tests which depend on the timing of asynchronous
// calls relative to the drain strategy use it so that the fake clock makes the order in which the
// calls complete exact, rather than dependent on scheduler latency.
func runBubble(t *testing.T, name string, f func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, f)
	})
}

func awaitResult(t testing.TB, prg Program, ctx context.Context, vars any) EvalResult {
	t.Helper()
	select {
	case res := <-prg.ConcurrentEval(ctx, vars):
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("ConcurrentEval() timed out")
		return EvalResult{}
	}
}

func TestConcurrentEvalAsync(t *testing.T) {
	env := testEnv(t, FunctionBindings(asyncDouble("async_double")))
	fac := ast.NewExprFactory()
	// async_double(21) + async_double(x)
	a := ast.NewAST(fac.NewCall(1, operators.Add,
		fac.NewCall(2, "async_double", fac.NewLiteral(3, types.Int(21))),
		fac.NewCall(4, "async_double", fac.NewIdent(5, "x")),
	), nil)
	prg := mustProgram(t, env, a,
		AsyncCompletionBufferSize(4),
		AsyncMaxConcurrency(2),
		ConcurrentDrainStrategy(async.DrainReady(time.Millisecond)),
	)
	vars := map[string]any{"x": int64(1)}
	if _, _, err := prg.Eval(vars); !errors.Is(err, errAsyncRequiresConcurrentEval) {
		t.Errorf("Eval() got %v, wanted errAsyncRequiresConcurrentEval", err)
	}
	if _, _, err := prg.ContextEval(context.Background(), vars); !errors.Is(err, errAsyncRequiresConcurrentEval) {
		t.Errorf("ContextEval() got %v, wanted errAsyncRequiresConcurrentEval", err)
	}

	runBubble(t, "concurrent eval", func(t *testing.T) {
		if res := awaitResult(t, prg, context.Background(), vars); res.Err != nil || res.Val != types.Int(44) {
			t.Errorf("ConcurrentEval() got (%v, %v), wanted (44, nil)", res.Val, res.Err)
		}
	})

	runBubble(t, "state tracking", func(t *testing.T) {
		prg := mustProgram(t, env, a, EvalOptions(OptTrackState), ConcurrentDrainStrategy(async.DrainNone()))
		res := awaitResult(t, prg, context.Background(), vars)
		if res.Err != nil || res.Val != types.Int(44) {
			t.Fatalf("ConcurrentEval() got (%v, %v), wanted (44, nil)", res.Val, res.Err)
		}
		if v, found := res.EvalDetails.State().Value(1); !found || v != types.Int(44) {
			t.Errorf("State().Value(1) got (%v, %t), wanted (44, true)", v, found)
		}
	})

	t.Run("extend shares async bindings", func(t *testing.T) {
		ext, err := env.Extend()
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if _, _, err := mustProgram(t, ext, a).Eval(vars); !errors.Is(err, errAsyncRequiresConcurrentEval) {
			t.Errorf("Eval() got %v, wanted errAsyncRequiresConcurrentEval", err)
		}
	})

	t.Run("bypass async protection", func(t *testing.T) {
		lit := ast.NewAST(fac.NewLiteral(1, types.True), nil)
		if _, _, err := mustProgram(t, env, lit).Eval(NoVars()); !errors.Is(err, errAsyncRequiresConcurrentEval) {
			t.Errorf("Eval() got %v, wanted errAsyncRequiresConcurrentEval", err)
		}
		if out, _, err := mustProgram(t, env, lit, BypassAsyncProtection()).Eval(NoVars()); err != nil || out != types.True {
			t.Errorf("Eval() with BypassAsyncProtection() got (%v, %v), wanted (true, nil)", out, err)
		}
	})

	runBubble(t, "with dispatcher", func(t *testing.T) {
		disp := interpreter.NewDispatcher()
		if err := disp.Add(asyncDouble("async_double")); err != nil {
			t.Fatalf("disp.Add() failed: %v", err)
		}
		syncEnv := testEnv(t)
		prg := mustProgram(t, syncEnv, a, WithDispatcher(disp, true))
		if _, _, err := prg.Eval(vars); !errors.Is(err, errAsyncRequiresConcurrentEval) {
			t.Errorf("Eval() got %v, wanted errAsyncRequiresConcurrentEval", err)
		}
		// The env bindings are replaced by the dispatcher, so '_+_' is not found.
		if res := awaitResult(t, prg, context.Background(), vars); res.Err == nil {
			t.Errorf("ConcurrentEval() got %v, wanted a no such overload error", res.Val)
		}
	})
}

func TestConcurrentEvalSync(t *testing.T) {
	env := testEnv(t)
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, operators.Add, fac.NewIdent(2, "x"), fac.NewLiteral(3, types.Int(1))), nil)
	prg := mustProgram(t, env, a)
	if res := awaitResult(t, prg, context.Background(), map[string]any{"x": int64(1)}); res.Err != nil || res.Val != types.Int(2) {
		t.Errorf("ConcurrentEval() got (%v, %v), wanted (2, nil)", res.Val, res.Err)
	}
	if res := awaitResult(t, prg, context.Background(), map[string]any{"x": "1"}); res.Err == nil {
		t.Errorf("ConcurrentEval() with a string input got %v, wanted error", res.Val)
	}
	if res := awaitResult(t, prg, context.Background(), 123); res.Err == nil {
		t.Error("ConcurrentEval(123) succeeded, wanted an invalid input error")
	}
	//lint:ignore SA1012 testing the nil context check
	if res := awaitResult(t, prg, nil, NoVars()); res.Err == nil { //nolint:staticcheck
		t.Error("ConcurrentEval(nil) succeeded, wanted error")
	}
	var nilPrg Program = (*prog)(nil)
	if res := awaitResult(t, nilPrg, context.Background(), NoVars()); res.Err == nil || !strings.Contains(res.Err.Error(), "program is nil") {
		t.Errorf("ConcurrentEval() got error %v, wanted error containing 'program is nil'", res.Err)
	}
}

func TestConcurrentEvalCancellation(t *testing.T) {
	env := testEnv(t, FunctionBindings(asyncBlock("block")))
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, "block"), nil)

	strategies := map[string]async.DrainStrategy{
		"drain none":  async.DrainNone(),
		"drain ready": async.DrainReady(time.Millisecond),
	}
	for name, strategy := range strategies {
		runBubble(t, name, func(t *testing.T) {
			prg := mustProgram(t, env, a, AsyncMaxConcurrency(-1), ConcurrentDrainStrategy(strategy))
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			res := awaitResult(t, prg, ctx, NoVars())
			if !errors.Is(res.Err, context.DeadlineExceeded) {
				t.Errorf("ConcurrentEval() got %v, wanted DeadlineExceeded", res.Err)
			}
		})
	}

	runBubble(t, "interrupt", func(t *testing.T) {
		prg := mustProgram(t, env, allLessThanTwo(), InterruptCheckFrequency(1))
		ctx, cancel := context.WithCancelCause(context.Background())
		cause := errors.New("stop")
		cancel(cause)
		res := awaitResult(t, prg, ctx, NoVars())
		if !errors.Is(res.Err, interpreter.InterruptError{}) || !errors.Is(res.Err, cause) {
			t.Errorf("ConcurrentEval(cancelled) got %v, wanted InterruptError wrapping the cause", res.Err)
		}
	})
}

func TestConcurrentEvalMaxConcurrency(t *testing.T) {
	synctest.Test(t, testConcurrentEvalMaxConcurrency)
}

func testConcurrentEvalMaxConcurrency(t *testing.T) {
	var live, maxLive atomic.Int32
	slow := &functions.Overload{
		Operator: "slow",
		Async: func(_ context.Context, args ...ref.Val) <-chan ref.Val {
			ch := make(chan ref.Val, 1)
			go func() {
				n := live.Add(1)
				for {
					m := maxLive.Load()
					if n <= m || maxLive.CompareAndSwap(m, n) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				live.Add(-1)
				ch <- args[0]
				close(ch)
			}()
			return ch
		},
	}
	env := testEnv(t, FunctionBindings(slow))
	fac := ast.NewExprFactory()
	// [slow(1), slow(2), slow(3), slow(4), slow(5), slow(6)]
	var elems []ast.Expr
	for i := int64(1); i <= 6; i++ {
		elems = append(elems, fac.NewCall(i*2, "slow", fac.NewLiteral(i*2+1, types.Int(i))))
	}
	a := ast.NewAST(fac.NewList(100, elems, nil), nil)
	obs := &countingObserver{}
	prg := mustProgram(t, env, a, AsyncMaxConcurrency(2), AsyncCallObserver(obs))
	res := awaitResult(t, prg, context.Background(), NoVars())
	if res.Err != nil {
		t.Fatalf("ConcurrentEval() failed: %v", res.Err)
	}
	if got := maxLive.Load(); got > 2 {
		t.Errorf("max observed concurrency = %d, wanted <= 2", got)
	}
	if started, finished := obs.counts(); started != 6 || finished != 6 {
		t.Errorf("observer got (%d started, %d finished), wanted (6, 6)", started, finished)
	}
}

func TestConcurrentEvalPanicRecovery(t *testing.T) {
	fac := ast.NewExprFactory()
	a := ast.NewAST(fac.NewCall(1, "panic_op", fac.NewLiteral(2, types.True)), nil)
	for _, tc := range []struct {
		name  string
		value any
		check func(error) bool
	}{
		{
			name:  "internal error",
			value: "boom",
			check: func(err error) bool { return err != nil && strings.Contains(err.Error(), "internal error: boom") },
		},
		{
			name:  "eval cancelled",
			value: interpreter.EvalCancelledError{Cause: interpreter.MemoryLimitExceeded, Message: "exceeded"},
			check: func(err error) bool {
				var cancelErr interpreter.EvalCancelledError
				return errors.As(err, &cancelErr) && cancelErr.Cause == interpreter.MemoryLimitExceeded
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t, FunctionBindings(&functions.Overload{
				Operator: "panic_op",
				Unary:    func(ref.Val) ref.Val { panic(tc.value) },
			}))
			res := awaitResult(t, mustProgram(t, env, a), context.Background(), NoVars())
			if !tc.check(res.Err) {
				t.Errorf("ConcurrentEval() got %v, wanted a recovered panic", res.Err)
			}
		})
	}
}

func TestConcurrentEvalDrainStrategy(t *testing.T) {
	fac := ast.NewExprFactory()
	// first(1) + second(2) + third(3)
	a := ast.NewAST(fac.NewCall(1, operators.Add,
		fac.NewCall(2, operators.Add,
			fac.NewCall(3, "first", fac.NewLiteral(4, types.Int(1))),
			fac.NewCall(5, "second", fac.NewLiteral(6, types.Int(2)))),
		fac.NewCall(7, "third", fac.NewLiteral(8, types.Int(3))),
	), nil)
	reevaluate := async.DrainAction{Reevaluate: true}
	wait := func(d time.Duration) async.DrainAction { return async.DrainAction{WaitDuration: d} }

	runBubble(t, "debounce timer reuse", func(t *testing.T) {
		env := testEnv(t, FunctionBindings(
			asyncIdentity("first", 0), asyncIdentity("second", 0), asyncIdentity("third", 0)))
		strategy := &scriptedDrain{steps: []func() async.DrainAction{
			func() async.DrainAction { return wait(50 * time.Millisecond) },
			// Let the debounce timer from the previous step fire before it is reused.
			func() async.DrainAction { time.Sleep(100 * time.Millisecond); return wait(time.Millisecond) },
		}, fallback: reevaluate}
		prg := mustProgram(t, env, a, ConcurrentDrainStrategy(strategy))
		if res := awaitResult(t, prg, context.Background(), NoVars()); res.Err != nil || res.Val != types.Int(6) {
			t.Errorf("ConcurrentEval() got (%v, %v), wanted (6, nil)", res.Val, res.Err)
		}
	})

	runBubble(t, "debounce timeout", func(t *testing.T) {
		env := testEnv(t, FunctionBindings(
			asyncIdentity("first", 0), asyncIdentity("second", 50*time.Millisecond), asyncIdentity("third", 50*time.Millisecond)))
		strategy := &scriptedDrain{steps: []func() async.DrainAction{
			func() async.DrainAction { return wait(time.Millisecond) },
		}, fallback: reevaluate}
		prg := mustProgram(t, env, a, ConcurrentDrainStrategy(strategy))
		if res := awaitResult(t, prg, context.Background(), NoVars()); res.Err != nil || res.Val != types.Int(6) {
			t.Errorf("ConcurrentEval() got (%v, %v), wanted (6, nil)", res.Val, res.Err)
		}
	})

	runBubble(t, "cancelled while debouncing", func(t *testing.T) {
		env := testEnv(t, FunctionBindings(asyncIdentity("first", 0), asyncBlock("second"), asyncBlock("third")))
		strategy := &scriptedDrain{fallback: wait(time.Hour)}
		prg := mustProgram(t, env, a, ConcurrentDrainStrategy(strategy))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if res := awaitResult(t, prg, ctx, NoVars()); !errors.Is(res.Err, context.DeadlineExceeded) {
			t.Errorf("ConcurrentEval() got %v, wanted DeadlineExceeded", res.Err)
		}
	})
}

// asyncIdentity returns an asynchronous overload which returns its argument after the delay.
func asyncIdentity(name string, delay time.Duration) *functions.Overload {
	return &functions.Overload{
		Operator: name,
		Async: func(_ context.Context, args ...ref.Val) <-chan ref.Val {
			ch := make(chan ref.Val, 1)
			go func() {
				time.Sleep(delay)
				ch <- args[0]
				close(ch)
			}()
			return ch
		},
	}
}

// scriptedDrain is a DrainStrategy which returns the result of each step in turn, and then the
// fallback action.
type scriptedDrain struct {
	mu       sync.Mutex
	steps    []func() async.DrainAction
	fallback async.DrainAction
}

func (s *scriptedDrain) NextAction([]async.Call, int) async.DrainAction {
	s.mu.Lock()
	if len(s.steps) == 0 {
		s.mu.Unlock()
		return s.fallback
	}
	step := s.steps[0]
	s.steps = s.steps[1:]
	s.mu.Unlock()
	return step()
}

func TestResolveCompletionBufferSize(t *testing.T) {
	for _, tc := range []struct {
		bufferSize     int
		maxConcurrency int
		want           int
	}{
		{want: defaultAsyncMaxConcurrency},
		{bufferSize: 3, want: 3},
		{maxConcurrency: 7, want: 7},
		{maxConcurrency: -1, want: defaultAsyncMaxConcurrency},
	} {
		p := &prog{asyncCompletionBufferSize: tc.bufferSize, asyncMaxConcurrency: tc.maxConcurrency}
		if got := p.resolveCompletionBufferSize(); got != tc.want {
			t.Errorf("resolveCompletionBufferSize(buffer=%d, max=%d) got %d, wanted %d",
				tc.bufferSize, tc.maxConcurrency, got, tc.want)
		}
	}
}

type countingObserver struct {
	mu       sync.Mutex
	started  int
	finished int
}

func (o *countingObserver) OnCallStarted(int64, string, string, []ref.Val) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.started++
}

func (o *countingObserver) OnCallFinished(int64, string, string, ref.Val) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.finished++
}

func (o *countingObserver) counts() (int, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.started, o.finished
}
