<script lang="ts">
  import type { SpeedSample } from "../types";
  import { formatSpeed } from "../format";
  import { i18n, tr } from "../i18n.svelte";

  let {
    samples = [],
    height = 110,
    compact = false,
  }: {
    samples: SpeedSample[];
    height?: number;
    compact?: boolean;
  } = $props();

  let canvas: HTMLCanvasElement | undefined = $state();

  $effect(() => {
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 300;
    const cssH = height;
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    // Subtle grid lines
    ctx.strokeStyle = "rgba(34, 53, 79, 0.55)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = (cssH / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(cssW, y);
      ctx.stroke();
    }

    const pts = samples.length > 0 ? samples : [{ timestamp: 0, up_bps: 0, down_bps: 0 }];
    let maxVal = 64 * 1024; // minimum 64 KB/s scale so idle line stays calm
    for (let i = 0; i < pts.length; i++) {
      if (pts[i].down_bps > maxVal) maxVal = pts[i].down_bps;
      if (pts[i].up_bps > maxVal) maxVal = pts[i].up_bps;
    }
    maxVal *= 1.15;

    const count = Math.max(pts.length, 60);
    const padOffset = count - pts.length;
    const stepX = cssW / Math.max(1, count - 1);

    const drawSeries = (getter: (s: SpeedSample) => number, stroke: string, fill: string) => {
      ctx.beginPath();
      for (let i = 0; i < pts.length; i++) {
        const x = (padOffset + i) * stepX;
        const y = cssH - Math.min(1, getter(pts[i]) / maxVal) * (cssH - 8) - 4;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = stroke;
      ctx.lineWidth = compact ? 1.5 : 2;
      ctx.stroke();

      // Area fill
      const firstX = padOffset * stepX;
      const lastX = (padOffset + pts.length - 1) * stepX;
      ctx.lineTo(lastX, cssH);
      ctx.lineTo(firstX, cssH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };

    drawSeries((s) => s.down_bps, "#22d3ee", "rgba(34, 211, 238, 0.14)");
    drawSeries((s) => s.up_bps, "#10b981", "rgba(16, 185, 129, 0.12)");

    if (!compact) {
      void i18n.lang;
      ctx.fillStyle = "#6c83a3";
      ctx.font = "10px Consolas, monospace";
      ctx.fillText(`${tr("สูงสุด", "Peak")}: ${formatSpeed(maxVal / 1.15)}`, 6, 12);
    }
  });
</script>

<canvas bind:this={canvas} style="width:100%; height:{height}px; display:block;"></canvas>
