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
	"errors"
	"testing"

	"cel.dev/cel-go/cel/typeenv"
	"cel.dev/cel-go/common/types"

	proto3pb "cel.dev/cel-go/test/proto3pb"
)

func TestNewCustomEnvDefaultTypes(t *testing.T) {
	env, err := NewCustomEnv()
	if err != nil {
		t.Fatalf("NewCustomEnv() failed: %v", err)
	}
	te := env.TypeEnv()
	if te == nil || !te.Sealed() {
		t.Fatalf("TypeEnv() got %v, wanted a sealed default type environment", te)
	}
	if _, found := te.CELTypeProvider().FindStructType("google.protobuf.Duration"); !found {
		t.Error("default type environment does not include the well-known types")
	}
	wantErr := errors.New("type environment failure")
	if _, err := newCustomEnv(func() (*typeenv.Env, error) { return nil, wantErr }); !errors.Is(err, wantErr) {
		t.Errorf("newCustomEnv() got %v, wanted %v", err, wantErr)
	}
	if _, err := NewCustomEnv(nil, EnableErrorOnBadPresenceTest(true)); err != nil {
		t.Errorf("NewCustomEnv() with a nil option failed: %v", err)
	}
	if _, err := NewCustomEnv(RegexProgramSizeLimit(-1)); err == nil {
		t.Error("NewCustomEnv(RegexProgramSizeLimit(-1)) succeeded, wanted error")
	}
}

func TestTypeEnvOption(t *testing.T) {
	const typeName = "google.expr.proto3.test.TestAllTypes"

	t.Run("sealed", func(t *testing.T) {
		te, err := typeenv.NewEnv(typeenv.Types(&proto3pb.TestAllTypes{}))
		if err != nil {
			t.Fatalf("typeenv.NewEnv() failed: %v", err)
		}
		if err := te.Seal(); err != nil {
			t.Fatalf("Seal() failed: %v", err)
		}
		env, err := NewCustomEnv(TypeEnv(te))
		if err != nil {
			t.Fatalf("NewCustomEnv(TypeEnv()) failed: %v", err)
		}
		if env.TypeEnv() != te {
			t.Error("TypeEnv() did not return the sealed type environment as-is")
		}
	})

	t.Run("unsealed", func(t *testing.T) {
		te, err := typeenv.NewEnv(typeenv.Types(&proto3pb.TestAllTypes{}), typeenv.JSONFieldNames(true))
		if err != nil {
			t.Fatalf("typeenv.NewEnv() failed: %v", err)
		}
		env, err := NewCustomEnv(TypeEnv(te))
		if err != nil {
			t.Fatalf("NewCustomEnv(TypeEnv()) failed: %v", err)
		}
		got := env.TypeEnv()
		if got == te || !got.Sealed() || te.Sealed() {
			t.Error("TypeEnv() of an unsealed type environment did not seal an extension of it")
		}
		if _, found := got.CELTypeProvider().FindStructFieldType(typeName, "singleInt64"); !found {
			t.Error("sealed extension does not index the registry by JSON field name")
		}
	})

	t.Run("errors", func(t *testing.T) {
		if _, err := NewCustomEnv(TypeEnv(nil)); !errors.Is(err, errNilTypeEnv) {
			t.Errorf("TypeEnv(nil) got %v, wanted %v", err, errNilTypeEnv)
		}
		te, err := typeenv.NewEnv(
			typeenv.CustomTypeProvider(&nonRegistryProvider{}),
			typeenv.JSONFieldNames(true),
		)
		if err != nil {
			t.Fatalf("typeenv.NewEnv() failed: %v", err)
		}
		if _, err := NewCustomEnv(TypeEnv(te)); err == nil {
			t.Error("TypeEnv() of a type environment which cannot be sealed succeeded, wanted error")
		}
	})

	t.Run("extend", func(t *testing.T) {
		env, err := NewCustomEnv()
		if err != nil {
			t.Fatalf("NewCustomEnv() failed: %v", err)
		}
		shared, err := env.Extend()
		if err != nil {
			t.Fatalf("Extend() failed: %v", err)
		}
		if shared.TypeEnv() != env.TypeEnv() {
			t.Error("Extend() did not share the parent's sealed type environment")
		}
		te, err := typeenv.NewEnv(typeenv.Types(&proto3pb.TestAllTypes{}))
		if err != nil {
			t.Fatalf("typeenv.NewEnv() failed: %v", err)
		}
		replaced, err := env.Extend(TypeEnv(te))
		if err != nil {
			t.Fatalf("Extend(TypeEnv()) failed: %v", err)
		}
		if _, found := replaced.TypeEnv().CELTypeProvider().FindStructType(typeName); !found {
			t.Errorf("Extend(TypeEnv()) FindStructType(%q) not found", typeName)
		}
		if _, found := env.TypeEnv().CELTypeProvider().FindStructType(typeName); found {
			t.Error("Extend(TypeEnv()) modified the parent's type environment")
		}
	})
}

// nonRegistryProvider implements the types.Provider interface without being a *types.Registry.
type nonRegistryProvider struct {
	types.Provider
}
