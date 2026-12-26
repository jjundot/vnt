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
        bg: "#0f1724",
        grid: "rgba(148, 163, 184, 0.14)",
        rx: "#60a5fa",
        rxTop: "rgba(96, 165, 250, 0.28)",
        rxBot: "rgba(96, 165, 250, 0.01)",
        tx: "#34d399",
        txTop: "rgba(52, 211, 153, 0.25)",
        txBot: "rgba(52, 211, 153, 0.01)",
      }
    : {
        bg: "#f8fafc",
        grid: "rgba(100, 116, 139, 0.12)",
        rx: "#2563eb",
        rxTop: "rgba(37, 99, 235, 0.2)",
        rxBot: "rgba(37, 99, 235, 0.01)",
        tx: "#059669",
        txTop: "rgba(5, 150, 105, 0.18)",
        txBot: "rgba(5, 150, 105, 0.01)",
      };

  const padTop = 10;
  const padBottom = 6;
  const chartW = w;
  const chartH = h - padTop - padBottom;

  ctx.fillStyle = colors.bg;
  ctx.fillRect(0, 0, w, h);

  const allValues = [...txArr, ...rxArr];
  let maxVal = allValues.length > 0 ? Math.max(...allValues) : 0;
  if (maxVal < 1024) maxVal = 1024;
  const niceMax = niceNumber(maxVal);

  maxLabel.value = "峰值 " + formatSpeed(niceMax);

  ctx.strokeStyle = colors.grid;
  ctx.lineWidth = 1;
  ctx.setLineDash([3, 3]);
  for (let i = 0; i <= 3; i++) {
    const y = padTop + (chartH / 3) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(chartW, y);
    ctx.stroke();
  }
  ctx.setLineDash([]);

  const drawLine = (data, strokeColor, topFill, botFill) => {
    if (data.length < 2) return;
    const step = chartW / (HISTORY_SIZE - 1);
    const offset = HISTORY_SIZE - data.length;

    const grad = ctx.createLinearGradient(0, padTop, 0, padTop + chartH);
    grad.addColorStop(0, topFill);
    grad.addColorStop(1, botFill);

    ctx.beginPath();
    ctx.moveTo(offset * step, padTop + chartH);
    for (let i = 0; i < data.length; i++) {
      const x = (offset + i) * step;
      const y = padTop + chartH - (data[i] / niceMax) * chartH;
      ctx.lineTo(x, y);
    }
    ctx.lineTo((offset + data.length - 1) * step, padTop + chartH);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    for (let i = 0; i < data.length; i++) {
      const x = (offset + i) * step;
      const y = padTop + chartH - (data[i] / niceMax) * chartH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.stroke();
  };

  drawLine(rxArr, colors.rx, colors.rxTop, colors.rxBot);
  drawLine(txArr, colors.tx, colors.txTop, colors.txBot);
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
    <div class="mb-2 flex items-center gap-4 text-xs text-[var(--n-sub)]">
      <span class="flex items-center gap-1.5">
        <span class="inline-block h-2 w-2 rounded-full dot-sage"></span>上传速率
      </span>
      <span class="flex items-center gap-1.5">
        <span class="inline-block h-2 w-2 rounded-full dot-frost"></span>下载速率
      </span>
      <span class="ml-auto font-mono text-[11.5px] text-[var(--n-dim)]">{{ maxLabel }}</span>
    </div>
    <canvas ref="canvasRef" class="block h-[144px] w-full rounded-xl border border-[var(--n-border)]"></canvas>
  </div>
</template>
