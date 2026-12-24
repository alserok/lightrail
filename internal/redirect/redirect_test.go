package redirect

import "testing"

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		wantErr bool
	}{
		{name: "zero port", port: 0, wantErr: true},
		{name: "negative port", port: -1, wantErr: true},
		{name: "port above range", port: 65536, wantErr: true},
		{name: "minimum port", port: 1},
		{name: "default listener port", port: 15001},
		{name: "maximum port", port: 65535},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (Config{Port: tt.port, ExemptUID: DefaultUID}).validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate(port=%d) error = %v, wantErr %v", tt.port, err, tt.wantErr)
			}
		})
	}
}
