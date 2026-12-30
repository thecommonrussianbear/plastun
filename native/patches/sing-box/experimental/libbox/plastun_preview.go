package libbox

import (
	"context"
	box "github.com/sagernet/sing-box"
	"os"
	"time"
)

type PlastunPreview struct {
	cancel context.CancelFunc
	ctx    context.Context
}

func NewPlastunPreview() *PlastunPreview {
	ctx, cancel := context.WithCancel(baseContext(nil))
	return &PlastunPreview{ctx: ctx, cancel: cancel}
}
func (p *PlastunPreview) Stop() { p.cancel() }
func (p *PlastunPreview) Run(config, marker string) error {
	defer p.Stop()
	options, e := parseConfig(p.ctx, config)
	if e != nil {
		return e
	}
	if p.ctx.Err() != nil {
		return nil
	}
	instance, e := box.New(box.Options{Context: p.ctx, Options: options})
	if e != nil {
		return e
	}
	defer instance.Close()
	if e = instance.Start(); e != nil {
		return e
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return nil
		case <-t.C:
			if _, e = os.Stat(marker); e == nil {
				return nil
			}
		}
	}
}
