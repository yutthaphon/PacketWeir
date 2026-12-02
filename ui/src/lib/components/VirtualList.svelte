<script lang="ts" generics="T">
  import type { Snippet } from "svelte";

  let {
    items = [],
    itemHeight = 32,
    height = 360,
    row,
  }: {
    items: T[];
    itemHeight?: number;
    height?: number;
    row: Snippet<[T, number]>;
  } = $props();

  let scrollTop = $state(0);
  const overscan = 6;

  let startIndex = $derived(Math.max(0, Math.floor(scrollTop / itemHeight) - overscan));
  let visibleCount = $derived(Math.ceil(height / itemHeight) + overscan * 2);
  let endIndex = $derived(Math.min(items.length, startIndex + visibleCount));
  let visibleItems = $derived(items.slice(startIndex, endIndex));
  let totalHeight = $derived(items.length * itemHeight);
  let offsetY = $derived(startIndex * itemHeight);

  function onScroll(e: Event) {
    scrollTop = (e.currentTarget as HTMLDivElement).scrollTop;
  }
</script>

<div class="vlist-viewport" style="height:{height}px;" onscroll={onScroll}>
  <div class="vlist-spacer" style="height:{totalHeight}px;">
    <div class="vlist-inner" style="transform:translateY({offsetY}px);">
      {#each visibleItems as item, idx (startIndex + idx)}
        <div class="vlist-row" style="height:{itemHeight}px;">
          {@render row(item, startIndex + idx)}
        </div>
      {/each}
    </div>
  </div>
</div>

<style>
  .vlist-viewport {
    overflow-y: auto;
    position: relative;
    will-change: scroll-position;
  }
  .vlist-spacer {
    position: relative;
    width: 100%;
  }
  .vlist-inner {
    position: absolute;
    left: 0;
    right: 0;
    top: 0;
  }
  .vlist-row {
    display: flex;
    align-items: center;
    border-bottom: 1px solid rgba(34, 53, 79, 0.5);
  }
</style>
