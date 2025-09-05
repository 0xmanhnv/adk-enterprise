package main

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	corebus "github.com/0xmanhnv/adk-core/bus"
	coreflag "github.com/0xmanhnv/adk-core/flag"
	corelogger "github.com/0xmanhnv/adk-core/logger"
	corestreams "github.com/0xmanhnv/adk-core/streams"
	coretypes "github.com/0xmanhnv/adk-core/types"

	"gopkg.in/yaml.v3"
)

type detectorConfig struct {
	Flag struct {
		Patterns []string `yaml:"patterns"`
	} `yaml:"flag"`
}

func loadPatterns() []string {
	path := os.Getenv("ADK_POLICY")
	if strings.TrimSpace(path) == "" {
		return []string{`(?i)(flag\{|CTF\{)[A-Za-z0-9_\-:]+\}`}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{`(?i)(flag\{|CTF\{)[A-Za-z0-9_\-:]+\}`}
	}
	var cfg detectorConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil || len(cfg.Flag.Patterns) == 0 {
		return []string{`(?i)(flag\{|CTF\{)[A-Za-z0-9_\-:]+\}`}
	}
	return cfg.Flag.Patterns
}

func main() {
	client, err := corebus.NewFromEnv()
	if err != nil {
		corelogger.LogError("detect_flag", "redis", err)
		return
	}
	ctx := context.Background()
	_ = client.EnsureGroup(ctx, corestreams.StreamDetectIn, corestreams.GroupDetect)

	patterns := loadPatterns()
	detector, _ := coreflag.NewMulti(patterns)
	consumer := "detect-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for {
		xs, err := client.ReadGroup(ctx, corestreams.GroupDetect, consumer, []string{corestreams.StreamDetectIn, ">"}, 50, 5*time.Second)
		if err != nil || len(xs) == 0 {
			continue
		}
		for _, st := range xs {
			for _, m := range st.Messages {
				var in coretypes.DetectIn
				if v, ok := m.Values["content"].(string); ok {
					in.Content = v
				}
				if v, ok := m.Values["round_id"].(string); ok {
					in.RoundID = v
				}
				if v, ok := m.Values["team_id"].(string); ok {
					in.TeamID = v
				}
				if ok, ex := detector.Detect([]byte(in.Content)); ok {
					vals := map[string]any{
						"round_id": in.RoundID,
						"team_id":  in.TeamID,
						"flag":     ex,
						"source":   "detect-flag",
					}
					_, _ = client.Add(ctx, corestreams.StreamFlagEvents, vals)
				}
				_ = client.Ack(ctx, st.Stream, corestreams.GroupDetect, m.ID)
			}
		}
	}
}
