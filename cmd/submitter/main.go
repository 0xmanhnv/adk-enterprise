package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	corebus "github.com/0xmanhnv/adk-core/bus"
	coreflag "github.com/0xmanhnv/adk-core/flag"
	corelogger "github.com/0xmanhnv/adk-core/logger"
	corestreams "github.com/0xmanhnv/adk-core/streams"
)

func main() {
	client, err := corebus.NewFromEnv()
	if err != nil {
		corelogger.LogError("submitter", "redis", err)
		return
	}
	ctx := context.Background()
	_ = client.EnsureGroup(ctx, corestreams.StreamFlagEvents, corestreams.GroupSubmit)
	_ = client.EnsureGroup(ctx, corestreams.StreamReportQueue, corestreams.GroupReport)

	sub, err := coreflag.NewFromEnv()
	if err != nil {
		corelogger.LogError("submitter", "submitter_init", err)
		return
	}
	consumer := "submit-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	for {
		xs, err := client.ReadGroup(ctx, corestreams.GroupSubmit, consumer, []string{corestreams.StreamFlagEvents, ">"}, 50, 5*time.Second)
		if err != nil || len(xs) == 0 {
			continue
		}
		for _, st := range xs {
			for _, m := range st.Messages {
				flagVal := ""
				if v, ok := m.Values["flag"].(string); ok {
					flagVal = v
				}
				roundID := asString(m.Values["round_id"])
				teamID := asString(m.Values["team_id"])
				if flagVal == "" {
					_ = client.Ack(ctx, st.Stream, corestreams.GroupSubmit, m.ID)
					continue
				}

				if ok, _, err := sub.Submit(ctx, flagVal); err == nil && ok {
					corelogger.LogFlag(roundID, teamID, "enterprise", "submitter", hash8(flagVal), 0)
					_, _ = client.Add(ctx, corestreams.StreamReportQueue, map[string]any{"msg": "FLAG OK: " + flagVal, "round": roundID})
				} else {
					corelogger.LogError("submitter", "submit", err)
				}
				_ = client.Ack(ctx, st.Stream, corestreams.GroupSubmit, m.ID)
			}
		}
	}
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func hash8(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])[:8]
}
