package main

import (
	"reflect"
	"testing"
)

func TestListVulnerableArgs(t *testing.T) {
	common := []string{"--vulnerable", "--include-transitive", "--format", "json", "--output-version", "1"}

	tests := []struct {
		name     string
		sdkMajor int
		config   string
		sources  []string
		want     []string
	}{
		{
			name:     "SDK 8 uses the verb-first form",
			sdkMajor: 8,
			want:     append([]string{"list", "app.sln", "package"}, common...),
		},
		{
			name:     "SDK 10 uses the noun-first form without implicit restore",
			sdkMajor: 10,
			want:     append([]string{"package", "list", "--project", "app.sln", "--no-restore"}, common...),
		},
		{
			name:     "config and sources are passed only when set",
			sdkMajor: 11,
			config:   "nuget.config",
			sources:  []string{"https://api.nuget.org/v3/index.json"},
			want: append(append([]string{"package", "list", "--project", "app.sln", "--no-restore"}, common...),
				"--config", "nuget.config", "--source", "https://api.nuget.org/v3/index.json"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := listVulnerableArgs(tt.sdkMajor, "app.sln", tt.config, tt.sources)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestParseSDKVersion(t *testing.T) {
	tests := []struct {
		in           string
		major, minor int
		wantErr      bool
	}{
		{in: "8.0.404\n", major: 8, minor: 0},
		{in: "10.0.100-rc.2.25502.107", major: 10, minor: 0},
		{in: "11.0.100", major: 11, minor: 0},
		{in: "garbage", wantErr: true},
	}
	for _, tt := range tests {
		v, err := parseSDKVersion(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseSDKVersion(%q) should fail", tt.in)
			}
			continue
		}
		if err != nil || v.major != tt.major || v.minor != tt.minor {
			t.Errorf("parseSDKVersion(%q) = %d.%d, %v", tt.in, v.major, v.minor, err)
		}
	}
}
