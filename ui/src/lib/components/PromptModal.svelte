<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import type {
    InteractiveVerdictChoice,
    InterfaceBinding,
    InterfaceFailMode,
    NetworkInterfaceInfo,
    PendingPrompt,
    PromptScope,
  } from "../types";
  import { countryFlagBadge } from "../flags";
  import { directionLabel, tr } from "../i18n.svelte";

  let {
    prompts = [],
    interfaces = [],
    defaultFailMode = "auto_failover",
    standalone = false,
    onAnswer,
  }: {
    prompts: PendingPrompt[];
    interfaces?: NetworkInterfaceInfo[];
    defaultFailMode?: InterfaceFailMode;
    standalone?: boolean;
    onAnswer: (
      promptId: string,
      choice: InteractiveVerdictChoice,
      options: {
        scope: PromptScope;
        bothDirections: boolean;
        interfaceBinding: InterfaceBinding | null;
      }
    ) => void;
  } = $props();

  let current = $derived(prompts[0] ?? null);
  let activeNics = $derived(interfaces.filter((i) => i.if_type !== "loopback"));

  let scope = $state<PromptScope>("app");
  let bothDirections = $state(true);
  let selectedIfIdx = $state<number>(0);
  let failMode = $state<InterfaceFailMode>("auto_failover");
  let lastPromptId = $state<string | null>(null);
  let nowSec = $state(Math.floor(Date.now() / 1000));
  let countdownTimer: ReturnType<typeof setInterval> | null = null;

  onMount(() => {
    countdownTimer = setInterval(() => {
      nowSec = Math.floor(Date.now() / 1000);
    }, 1000);
  });

  onDestroy(() => {
    if (countdownTimer) clearInterval(countdownTimer);
  });

  let remainingSec = $derived(
    current ? Math.max(0, current.expires_at - nowSec) : 0
  );

  $effect(() => {
    if (current && current.prompt_id !== lastPromptId) {
      lastPromptId = current.prompt_id;
      scope = "app";
      bothDirections = true;
      selectedIfIdx = 0;
      failMode = defaultFailMode;
    }
  });

  function protoName(p: PendingPrompt["protocol"]): string {
    if (typeof p === "string") return p.toUpperCase();
    return `PROTO ${p.other}`;
  }

  function submit(choice: InteractiveVerdictChoice) {
    if (!current) return;
    let interfaceBinding: InterfaceBinding | null = null;
    if (selectedIfIdx > 0) {
      const nic = activeNics.find((n) => n.if_index === Number(selectedIfIdx));
      if (nic) {
        interfaceBinding = {
          interface_luid: nic.luid,
          interface_index: nic.if_index,
          interface_name: nic.friendly_name,
          fail_mode: failMode,
          currently_failed_over: false,
        };
      }
    }
    onAnswer(current.prompt_id, choice, {
      scope,
      bothDirections,
      interfaceBinding,
    });
  }
</script>

{#if current}
  {@const flag = countryFlagBadge(current.country_code)}
  <div class={standalone ? "standalone-wrap" : "modal-backdrop"}>
    <div class={standalone ? "standalone-card" : "modal-card"}>
      <div class="row" style="justify-content:space-between; margin-bottom:6px;">
        <span class="badge amber">
          ⏸ {tr(`พักการเชื่อมต่อไว้รอคำสั่ง (${prompts.length}) · ${remainingSec}วิ`, `Connection Held Pending Decision (${prompts.length}) · ${remainingSec}s`)}
        </span>
        <div class="row" style="gap:4px;">
          <span class="badge cyan">{directionLabel(current.direction)}</span>
          <span class="badge muted">{protoName(current.protocol)}</span>
        </div>
      </div>
      <div class="muted" style="font-size:10.5px; margin-bottom:8px;">
        {tr(
          "กักแพ็กเก็ตไว้ในคิวแล้ว — แอปจะหมุนรอโดยไม่ขึ้น No Internet และไม่มีข้อมูลรั่วออกไปก่อนคุณกดเลือก",
          "Packets are held in RAM — the app waits without an immediate disconnect error and zero data leaks before you decide."
        )}
      </div>

      <div class="row" style="gap:8px; margin-bottom:4px;">
        {#if current.app.icon_png_base64}
          <img
            src={`data:image/png;base64,${current.app.icon_png_base64}`}
            alt=""
            width="24"
            height="24"
            style="flex-shrink:0;"
          />
        {:else}
          <span style="font-size:20px;">⚙</span>
        {/if}
        <div class="col" style="gap:2px; min-width:0;">
          <div class="row" style="gap:5px; flex-wrap:wrap;">
            <h3 class="truncate" style="font-size:15px;">{current.app.display_name}</h3>
            {#if current.app.is_signed === true}
              <span
                class="badge green"
                style="font-size:10px;"
                title={current.app.signer_name ?? tr("ตรวจสอบลายเซ็นดิจิทัลแล้ว", "Authenticode Verified")}
              >
                ✓ {current.app.signer_name ? current.app.signer_name : tr("ลงนามแล้ว", "Signed")}
              </span>
            {:else if current.app.is_signed === false}
              <span class="badge amber" style="font-size:10px;">
                ⚠ {tr("ไม่มีลายเซ็น", "Unsigned")}
              </span>
            {/if}
            {#if current.app.is_risky_path}
              <span class="badge rose" style="font-size:10px;">
                🚨 {tr("พาธเสี่ยง", "Risky Path")}
              </span>
            {/if}
          </div>
          <div class="muted mono truncate" style="font-size:10.5px;" title={current.app.exe_path}>
            {current.app.service_name ? `[${tr("เซอร์วิส", "Service")}: ${current.app.service_name}] ` : ""}{current.app.exe_path}
          </div>
          {#if current.app.parent_name}
            <div class="muted" style="font-size:10.5px;">
              ↳ {tr("เรียกเปิดโดย", "Spawned by")}: <span class="mono" style="color:var(--text-1);">{current.app.parent_name}</span>
            </div>
          {/if}
        </div>
      </div>

      <div class="card" style="background:var(--bg-0); margin:10px 0; padding:9px 10px;">
        <div class="row" style="justify-content:space-between;">
          <span class="muted">{tr("ปลายทาง:", "Destination:")}</span>
          <span class="mono truncate" style="max-width:300px; color:var(--cyan);">
            {current.hostname ? `${current.hostname} (${current.remote_ip}:${current.remote_port})` : `${current.remote_ip}:${current.remote_port}`}
          </span>
        </div>
        <div class="row" style="justify-content:space-between; margin-top:4px;">
          <span class="muted">{tr("ประเทศ / ผู้ให้บริการ:", "Country / ASN:")}</span>
          <span class="truncate" style="max-width:300px;">
            {flag.emoji} {flag.label} {current.asn_org ? `· ${current.asn_org}` : ""}
          </span>
        </div>
      </div>

      <!-- Scope & Direction Selectors -->
      <div class="col" style="gap:7px; margin-bottom:10px; font-size:12px;">
        <div class="row" style="justify-content:space-between;">
          <span class="muted">{tr("ขอบเขตกฎ:", "Rule Scope:")}</span>
          <div class="row" style="gap:4px;">
            <button
              class="sm {scope === 'app' ? 'primary' : ''}"
              onclick={() => (scope = "app")}
            >
              {tr("ทั้งโปรแกรมนี้", "Entire App")}
            </button>
            <button
              class="sm {scope === 'exact_ip' ? 'primary' : ''}"
              onclick={() => (scope = "exact_ip")}
            >
              {tr(`เฉพาะ IP ${current.remote_ip}`, `Only IP ${current.remote_ip}`)}
            </button>
          </div>
        </div>

        <div class="row" style="justify-content:space-between;">
          <span class="muted">{tr("ทิศทางที่บังคับ:", "Direction:")}</span>
          <div class="row" style="gap:4px;">
            <button
              class="sm {bothDirections ? 'primary' : ''}"
              onclick={() => (bothDirections = true)}
            >
              {tr("ทั้งเข้าและออก (Both)", "Both Directions")}
            </button>
            <button
              class="sm {!bothDirections ? 'primary' : ''}"
              onclick={() => (bothDirections = false)}
            >
              {tr(
                `เฉพาะฝั่ง ${current.direction === "outbound" ? "ขาออก" : "ขาเข้า"}`,
                `Only ${current.direction === "outbound" ? "Outbound" : "Inbound"}`
              )}
            </button>
          </div>
        </div>

        <!-- Multi-Interface Selection inside Popup -->
        <div class="col" style="gap:4px; background:var(--bg-0); padding:8px; border-radius:6px; border:1px solid var(--border);">
          <div class="row" style="justify-content:space-between;">
            <span class="muted">🔀 {tr("ช่องทางอินเทอร์เน็ต (Multi-Interface):", "Network Interface (Multi-Interface):")}</span>
          </div>
          <select bind:value={selectedIfIdx} style="width:100%;">
            <option value={0}>{tr("ใช้เน็ตหลักอัตโนมัติ (Default Interface)", "Use Default Interface automatically")}</option>
            {#each activeNics as nic}
              <option value={nic.if_index}>
                {nic.friendly_name} {nic.oper_up ? tr("● ออนไลน์", "● UP") : tr("○ ออฟไลน์", "○ DOWN")} ({nic.ipv4_addrs[0] ?? tr("ไม่มี IP", "No IP")})
              </option>
            {/each}
          </select>
          {#if selectedIfIdx > 0}
            <select bind:value={failMode} style="width:100%;">
              <option value="auto_failover">
                {tr("หากสายหลุด → Auto-Failover (สลับกลับเน็ตหลักอัตโนมัติ)", "On disconnect → Auto-Failover (reroute to default NIC)")}
              </option>
              <option value="strict_kill_switch">
                {tr("หากสายหลุด → Strict Kill-Switch (ตัดเน็ตห้ามรั่ว)", "On disconnect → Strict Kill-Switch (block to prevent leak)")}
              </option>
            </select>
          {/if}
        </div>
      </div>

      <!-- Action Buttons -->
      <div class="row" style="flex-wrap:wrap; justify-content:flex-end; gap:6px;">
        <button class="danger" onclick={() => submit({ kind: "block_always" })}>
          ✕ {tr("บล็อกถาวร", "Block Always")}
        </button>
        <button onclick={() => submit({ kind: "block_once" })}>
          {tr("บล็อกครั้งนี้", "Block Once")}
        </button>
        <button onclick={() => submit({ kind: "allow_minutes", minutes: 15 })}>
          {tr("อนุญาต 15 นาที", "Allow 15m")}
        </button>
        <button
          onclick={() => submit({ kind: "allow_until_exit" })}
          title={tr("อนุญาตไปเรื่อยๆ จนกว่าโปรแกรมนี้จะปิดตัวลง", "Allow until this process terminates")}
        >
          {tr("อนุญาตจนปิดแอป", "Allow Until Exit")}
        </button>
        <button onclick={() => submit({ kind: "allow_once" })}>
          {tr("อนุญาตครั้งนี้", "Allow Once")}
        </button>
        <button class="success" onclick={() => submit({ kind: "allow_always" })}>
          ✓ {tr("อนุญาตถาวร", "Allow Always")}
        </button>
      </div>
    </div>
  </div>
{:else if standalone}
  <div class="standalone-wrap">
    <div class="standalone-card" style="text-align:center; padding:24px;">
      <p class="muted">{tr("ไม่มีคำขอเชื่อมต่อที่รอการตัดสินใจ", "No pending connection prompts")}</p>
    </div>
  </div>
{/if}

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(4, 8, 15, 0.78);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 999;
  }
  .modal-card {
    width: 470px;
    max-width: 94vw;
    max-height: 92vh;
    overflow-y: auto;
    background: var(--bg-1);
    border: 1px solid var(--amber);
    border-radius: 10px;
    padding: 16px;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.65);
  }
  .standalone-wrap {
    width: 100vw;
    height: 100vh;
    background: #080d14;
    padding: 12px;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
  }
  .standalone-card {
    flex: 1;
    background: var(--bg-1);
    border: 1px solid var(--amber);
    border-radius: 10px;
    padding: 14px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
</style>
