<script setup lang="ts">
import { ref } from "vue";
import axios from "axios";
import { CryptoKitClient, attachCryptoInterceptors } from "@wuwenjun/crypto-kit";

const serverBaseURL = "http://localhost:3000";
const client = new CryptoKitClient({ serverBaseURL });

const http = axios.create({ baseURL: serverBaseURL });
attachCryptoInterceptors(http, client);

const input = ref("hello");
const output = ref<any>(null);
const session = ref<any>(null);
const error = ref<string>("");

async function doPing() {
  error.value = "";
  output.value = null;
  try {
    const res = await http.post("/api/ping", null);
    output.value = res.data;
    session.value = client.getSessionInfo();
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  }
}

async function doEcho() {
  error.value = "";
  output.value = null;
  try {
    const res = await http.post("/api/echo", { message: input.value, at: Date.now() });
    output.value = res.data;
    session.value = client.getSessionInfo();
  } catch (e: any) {
    error.value = e?.message ?? String(e);
  }
}
</script>

<template>
  <div style="max-width: 960px; margin: 40px auto; font-family: ui-sans-serif, system-ui;">
    <h2>@wuwenjun/crypto-kit demo</h2>
    <p style="color: #666; margin-top: 4px">
      RSA 握手协商会话密钥 + SM4 加密业务数据 + 签名验签 + 重放保护（axios 拦截器）
    </p>

    <div style="display: flex; gap: 12px; margin: 16px 0">
      <button @click="doPing">GET /api/ping</button>
      <button @click="doEcho">POST /api/echo</button>
      <input v-model="input" style="flex: 1" placeholder="message" />
    </div>

    <div v-if="error" style="color: #b91c1c; margin: 8px 0">{{ error }}</div>

    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 16px">
      <div>
        <h3 style="margin: 0 0 8px">Session</h3>
        <pre style="background: #111827; color: #e5e7eb; padding: 12px; border-radius: 8px; overflow: auto">{{
          JSON.stringify(session, null, 2)
        }}</pre>
      </div>
      <div>
        <h3 style="margin: 0 0 8px">Response</h3>
        <pre style="background: #111827; color: #e5e7eb; padding: 12px; border-radius: 8px; overflow: auto">{{
          JSON.stringify(output, null, 2)
        }}</pre>
      </div>
    </div>
  </div>
</template>
