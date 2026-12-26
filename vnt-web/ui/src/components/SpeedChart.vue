<script setup>
import { ref, watch, onMounted, nextTick } from "vue";
import { formatSpeed, niceNumber } from "../utils/format";

const props = defineProps({
  history: { type: Object, required: true }, // { tx: [], rx: [] }
  size: { type: Number, default: 60 },
});

const canvasRef = ref(null);
const maxLabel = ref("");

const draw = () => {
  const canvas = canvasRef.value;
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const txArr = props.history ? props.history.tx : [];
  const rxArr = props.history ? props.history.rx : [];
  const HISTORY_SIZE = props.size;

  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (rect.width === 0) return;
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const w = rect.width;
  const h = rect.height;
  const isDark = document.documentElement.classList.contains("dark");
  const colors = isDark
    ? {
        bg: "#141923",
        grid: "rgba(148, 163, 184, 0.16)",
        rx: "#6b9ee8",
        rxFill: "rgba(107, 158, 232, 0.16)",
        tx: "#4bc49c",
        txFill: "rgba(75, 196, 156, 0.16)",
      }
    : {
        bg: "#f6f8fb",
        grid: "rgba(79, 93, 114, 0.14)",
        rx: "#3167a3",
        rxFill: "rgba(49, 103, 163, 0.13)",
        tx: "#1d8d6c",
        txFill: "rgba(29, 141, 108, 0.13)",
      };

  const padTop = 6;
  const padBottom = 4;
  const chartW = w;
  const chartH = h - padTop - padBottom;

  ctx.fillStyle = colors.bg;
  ctx.fillRect(0, 0, w, h);

  const allValues = [...txArr, ...rxArr];
  let maxVal = allValues.length > 0 ? Math.max(...allValues) : 0;
  if (maxVal < 1024) maxVal = 1024;
  const niceMax = niceNumber(maxVal);

  maxLabel.value = "峰值: " + formatSpeed(niceMax);

  ctx.strokeStyle = colors.grid;
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = padTop + (chartH / 3) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(chartW, y);
    ctx.stroke();
  }
  for (let i = 0; i <= 6; i++) {
    const x = (chartW / 6) * i;
    ctx.beginPath();
    ctx.moveTo(x, padTop);
    ctx.lineTo(x, padTop + chartH);
    ctx.stroke();
  }

  const drawLine = (data, strokeColor, fillColor) => {
    if (data.length < 2) return;
    const step = chartW / (HISTORY_SIZE - 1);
    const offset = HISTORY_SIZE - data.length;

    ctx.beginPath();
    ctx.moveTo(offset * step, padTop + chartH);
    for (let i = 0; i < data.length; i++) {
      const x = (offset + i) * step;
      const y = padTop + chartH - (data[i] / niceMax) * chartH;
      ctx.lineTo(x, y);
    }
    ctx.lineTo((offset + data.length - 1) * step, padTop + chartH);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();

    ctx.beginPath();
    for (let i = 0; i < data.length; i++) {
      const x = (offset + i) * step;
      const y = padTop + chartH - (data[i] / niceMax) * chartH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.5;
    ctx.stroke();
  };

  drawLine(rxArr, colors.rx, colors.rxFill);
  drawLine(txArr, colors.tx, colors.txFill);
};

onMounted(() => nextTick(draw));

watch(
  () => [props.history?.tx?.length, props.history?.rx?.length, props.history?.tx?.at(-1), props.history?.rx?.at(-1)],
  () => nextTick(draw),
);

defineExpose({ draw });
</script>

<template>
  <div>
    <div class="mb-1.5 flex items-center gap-3 text-[11px] text-[var(--n-dim)]">
      <span class="flex items-center gap-1.5">
        <span class="inline-block h-0.5 w-2.5 dot-sage"></span>上传
      </span>
      <span class="flex items-center gap-1.5">
        <span class="inline-block h-0.5 w-2.5 dot-frost"></span>下载
      </span>
      <span class="ml-auto font-mono">{{ maxLabel }}</span>
    </div>
    <canvas ref="canvasRef" class="block h-[112px] w-full rounded-[4px] border border-[var(--n-border)]"></canvas>
  </div>
</template>
