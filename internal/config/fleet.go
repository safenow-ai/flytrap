package config

import (
	"os"
	"time"
)

// Fleet connects this Flytrap to a management server (docs/fleet.md). It is off unless a URL and a
// token (or an enrollment token, or credentials saved by `flytrap connect`) are present.
type Fleet struct {
	// URL is the management server's fleet API base, e.g. https://fleet.example.com/api/fleet/v1.
	URL string `yaml:"url"`
	// Token is an already-issued sensor token, used as is. It wins over saved credentials.
	Token string `yaml:"token"`
	// EnrollToken enrolls this Flytrap on start when there are no saved credentials; the sensor
	// token it gets back is saved in $FLYTRAP_HOME/fleet/credentials.json.
	EnrollToken string `yaml:"enroll_token"`
	// Name is this sensor's name on the management server (default: the host name).
	Name string `yaml:"name"`
	// Interval between syncs when the server does not say otherwise (default 15s).
	Interval Duration `yaml:"interval"`
}

func defaultFleet(f *Fleet) {
	f.Interval = Duration{15 * time.Second}
}

func (f *Fleet) applyEnv() {
	for env, dst := range map[string]*string{"FLYTRAP_FLEET_URL": &f.URL, "FLYTRAP_FLEET_TOKEN": &f.Token,
		"FLYTRAP_FLEET_ENROLL_TOKEN": &f.EnrollToken, "FLYTRAP_FLEET_NAME": &f.Name} {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
}
