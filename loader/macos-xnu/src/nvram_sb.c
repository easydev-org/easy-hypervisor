#include "common.h"
#include "app.h"
#include "console.h"

/*
 * Apple Secure Boot NVRAM bootstrap, mirroring what Apple's boot.efi does
 * (and what OpenCore's OcAppleImg4BootstrapValues /
 * OcAppleSecureBootBootstrapValues do).
 *
 * AppleImage4 on macOS 14 checks the image4 manifest against these
 * variables (ApBoardID, ApChipID, CertificateEpoch, ApSecurityDomain,
 * ApProductionStatus, ApSecurityMode, EffectiveProductionStatus,
 * EffectiveSecurityMode, ApECID, MixNMatchPreventionStatus,
 * CryptoDigestMethod, HardwareModel, InternalUseOnlyUnit).  Without them the
 * trust evaluation fails with ENOENT and APFS cannot mount the sealed system
 * snapshot.  For the generic x86 "x86legacy" model the values are fixed and
 * the ECID is derived from the platform system-id.
 */

static EFI_GUID g_apple_secure_boot_var_guid = {
  0x94B73556, 0x2197, 0x4702,
  { 0x82, 0xA8, 0x3E, 0x13, 0x37, 0xDA, 0xFB, 0xFB }
};

static EFI_GUID g_apple_vendor_var_guid = {
  0x4D1EDE05, 0x38C7, 0x4A6A,
  { 0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x8C, 0x14 }
};

#define SB_VAR_ATTR (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

static EFI_STATUS sb_set_var(
    AppContext *ctx, const CHAR16 *name, VOID *data, UINTN size) {
  return uefi_call_wrapper(
      ctx->rt->SetVariable, 5,
      (CHAR16 *)name,
      &g_apple_secure_boot_var_guid,
      SB_VAR_ATTR,
      size,
      data);
}

static VOID sb_get_system_id(AppContext *ctx, UINT8 out[16]) {
  static const EFI_GUID apple_vendor = {
    0x4D1EDE05, 0x38C7, 0x4A6A,
    { 0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x8C, 0x14 }
  };
  UINTN size = 16;
  EFI_STATUS status = uefi_call_wrapper(
      ctx->rt->GetVariable, 5,
      L"system-id", &apple_vendor, NULL, &size, out);
  if (EFI_ERROR(status) || size != 16) {
    /* Fall back to a deterministic non-zero UUID. */
    SetMem(out, 16, 0);
    out[0] = 0x67; out[1] = 0xD7; out[2] = 0x1F; out[3] = 0x75;
    out[4] = 0x74; out[5] = 0x87; out[6] = 0x4C; out[7] = 0x8D;
    out[8] = 0xA8; out[9] = 0x07; out[10] = 0x4A; out[11] = 0x90;
    out[12] = 0x2F; out[13] = 0x60; out[14] = 0x80; out[15] = 0x9A;
  }
}

EFI_STATUS app_bootstrap_secure_boot_nvram(AppContext *ctx) {
  EFI_STATUS status;
  UINT32 chip_id = 0x8012;
  UINT32 board_id = 0xF0;          /* x86legacy */
  UINT32 security_domain = 1;
  UINT8 prod_status = 1;
  UINT8 security_mode = 1;
  UINT8 effective_prod = 1;
  UINT8 effective_sec = 1;
  UINT8 cert_epoch = 2;
  UINT8 mix_n_match = 0;
  UINT8 internal_use = 1;
  UINT64 ecid = 0;
  UINT8 uuid[16];
  CHAR8 digest_method[16];
  CHAR8 hardware_model[16];
  CHAR8 bridge_model[16];

  /* ECID comes from the Apple vendor variable "system-id" (or our fallback). */
  sb_get_system_id(ctx, uuid);
  CopyMem(&ecid, uuid, 8);

  SetMem(digest_method, sizeof(digest_method), 0);
  CopyMem(digest_method, "sha2-384", 9);
  SetMem(hardware_model, sizeof(hardware_model), 0);
  CopyMem(hardware_model, "x86legacyap", 12);
  SetMem(bridge_model, sizeof(bridge_model), 0);
  CopyMem(bridge_model, "X86LEGACYAP", 12);

  status = uefi_call_wrapper(ctx->rt->SetVariable, 5,
      L"BridgeOSHardwareModel", &g_apple_vendor_var_guid,
      SB_VAR_ATTR, 12, bridge_model);
  if (EFI_ERROR(status))
    log_info(L"SB: BridgeOSHardwareModel set failed: %r\r\n", status);

  status = sb_set_var(ctx, L"ApECID", &ecid, sizeof(ecid));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"ApChipID", &chip_id, sizeof(chip_id));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"ApBoardID", &board_id, sizeof(board_id));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"ApSecurityDomain", &security_domain, sizeof(security_domain));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"ApProductionStatus", &prod_status, sizeof(prod_status));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"ApSecurityMode", &security_mode, sizeof(security_mode));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"EffectiveProductionStatus", &effective_prod, sizeof(effective_prod));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"EffectiveSecurityMode", &effective_sec, sizeof(effective_sec));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"CertificateEpoch", &cert_epoch, sizeof(cert_epoch));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"MixNMatchPreventionStatus", &mix_n_match, sizeof(mix_n_match));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"CryptoDigestMethod", digest_method, sizeof(digest_method));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"HardwareModel", hardware_model, sizeof(hardware_model));
  if (EFI_ERROR(status)) goto fail;
  status = sb_set_var(ctx, L"InternalUseOnlyUnit", &internal_use, sizeof(internal_use));
  if (EFI_ERROR(status)) goto fail;

  {
    UINT32 rb = 0;
    UINTN rbsz = sizeof(rb);
    EFI_STATUS rs = uefi_call_wrapper(
        ctx->rt->GetVariable, 5,
        L"ApBoardID", &g_apple_secure_boot_var_guid, NULL, &rbsz, &rb);
    log_info(L"SB: readback ApBoardID status=%r size=%lu val=0x%x\r\n",
             rs, (UINT64)rbsz, rb);
  }

  log_info(L"SB: Apple Secure Boot NVRAM bootstrapped (ECID=%lx)\r\n", ecid);
  return EFI_SUCCESS;

fail:
  log_error(L"SB: SetVariable failed: %r\r\n", status);
  return status;
}
