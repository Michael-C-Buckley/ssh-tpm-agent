//go:build goexperiment.runtimesecret

package key

import "runtime/secret"

func secretDo(fn func()) {
	secret.Do(fn)
}
