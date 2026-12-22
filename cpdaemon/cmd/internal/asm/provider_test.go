package asm

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A config written before listen.http.address had a default sets only the port.
func TestSetDefaults_httpListensOnLoopback(t *testing.T) {
	vp := viper.New()
	vp.SetConfigType("json")
	require.NoError(t, vp.ReadConfig(strings.NewReader(`{"listen": {"http": {"port": 9022}}}`)))
	SetDefaults(vp)
	assert.Equal(t, "127.0.0.1", vp.GetString(VKey.Listen.Http.Address))

	vp.Set(VKey.Listen.Http.Address, "0.0.0.0")
	assert.Equal(t, "0.0.0.0", vp.GetString(VKey.Listen.Http.Address))
}

func TestGetMux_pprof(t *testing.T) {
	pprofPaths := []string{"/debug/pprof/", "/debug/pprof/goroutine", "/debug/pprof/trace?seconds=0.01"}

	tests := []struct {
		name      string
		configure func(*viper.Viper)
		wantPprof int
	}{
		{"off by default", func(*viper.Viper) {}, http.StatusNotFound},
		{"on when enabled", func(vp *viper.Viper) { vp.Set("listen.http.pprof", true) }, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vp := viper.New()
			SetDefaults(vp)
			tt.configure(vp)
			mux, err := GetMux(&Instance{Sg: make(Singleton), Vp: vp})
			require.NoError(t, err)

			get := func(path string) int {
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				return rec.Code
			}
			assert.Equal(t, http.StatusOK, get("/"))
			for _, path := range pprofPaths {
				assert.Equal(t, tt.wantPprof, get(path), path)
			}
		})
	}
}
