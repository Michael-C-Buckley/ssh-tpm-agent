//go:build !goexperiment.runtimesecret

package key

func secretDo(fn func()) {
	fn()
}
