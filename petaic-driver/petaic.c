/* Petaic MOC-5157 protocol core.
 *
 * Every protocol fact here was recovered from PetaicTouchFP.dll (UMDF driver)
 * and confirmed against USB captures plus live Linux runs; see
 * linux-driver-plan.md and linux-suspend-exit-plan.md for the evidence.
 *
 * Lifecycle rules that matter (all taken from the Windows driver):
 *  - The firmware performs the "MOC setup" control handshake lazily before
 *    the first bulk command of a session, and the handshake is re-done after
 *    a CANCEL (PetaicMoCSubCmdTransfer / sub_180008A14: it clears
 *    "SubCmdSent" when FPDCode == 0x0C).
 *  - Capture commands (0xC0/0xC4/0xC8/0xCA) are waited on with an INFINITE
 *    timeout on Windows; the only supported way out is the CANCEL command.
 *    A capture must therefore never be abandoned without sending 0x0C first,
 *    otherwise the firmware stays blocked and every later open fails.
 *  - A USB port reset does not clear that firmware state.  TRIGGER_SENSOR_RESET
 *    (0x20) is exposed by the Windows driver as IOCTL 0x440008 (OnReset) and
 *    is tried as part of the recovery sequence.
 *
 * SPDX-License-Identifier: LicenseRef-Petaic-NonCommercial-GPL-3.0
 *
 * Copyright (C) 2026 FTmenghen <FTmenghen@vip.qq.com>
 *
 * This project is licensed under the Non-Commercial GPL License
 * (GPL-3.0 with a non-commercial use restriction). It is provided for
 * learning, research, testing and other non-commercial purposes only.
 *
 * You may use, copy, modify and distribute this software for
 * non-commercial purposes provided that this notice is retained and
 * derivative works are distributed under the same license. Any
 * commercial use requires prior written permission from the copyright
 * holder.
 *
 * This software is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the LICENSE
 * file for details.
 */
#include "petaic.h"

#include <libusb.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TIMEOUT_MS PETAIC_CMD_TIMEOUT_MS
#define INIT_TIMEOUT_MS PETAIC_CTRL_TIMEOUT_MS
#define CAPTURE_TIMEOUT_MS PETAIC_CAPTURE_TIMEOUT_MS

#define DB_GUID_BYTES                                    \
  0xcd, 0xe9, 0xab, 0x52, 0xc7, 0xad, 0x52, 0x40, 0xb0, \
      0x28, 0x50, 0x4f, 0xfe, 0x22, 0x18, 0x8b
#define DB_SLOT_CAPACITY 10
#define ENROLL_GOAL_DEFAULT 12

/* 80-byte record body used for COMMIT when the chip database is empty (there
 * is no existing record to derive it from).  Layout recovered from the
 * Windows USB capture: type/len/format fields, GUID, zero padding, tail.
 * The GUID is the per-database record GUID observed on this device
 * (linux-driver-plan.md section 14/17). */
static const uint8_t default_record_body[80] = {
  0x03, 0x00, 0x00, 0x00,       /* template type */
  0x1c, 0x00, 0x00, 0x00,       /* record body length */
  0x01, 0x05, 0x00, 0x00,       /* format flags */
  0x05, 0x00, 0x00, 0x00,       /* field size */
  0x15, 0x00, 0x00, 0x00,       /* record field count */
  0x5d, 0x67, 0x70, 0x3b, 0x60, 0xcc, 0x43, 0x73,
  0x49, 0xe1, 0x39, 0x7b, 0xe9, 0x03, 0x00, 0x00, /* database/domain GUID */
  /* 40 bytes zero padding, tail at 76..79 is filled in at runtime */
};

static petaic_log_fn log_fn;

void petaic_set_log(petaic_log_fn fn) { log_fn = fn; }

static void plog(const char *fmt, ...) {
  char buf[256];
  va_list ap;
  if (log_fn == NULL)
    return;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  log_fn(buf);
}

struct petaic_dev {
  libusb_context *ctx;
  libusb_device_handle *h;
  int interface_claimed;
  pthread_mutex_t out_lock;
  volatile int abort_requested;
  /* Whether the firmware's MOC setup is armed.  The Windows transfer layer
   * only performs the control handshake when this is clear; CANCEL clears
   * it, so the next bulk command re-arms the session first. */
  volatile int handshake_done;
  uint8_t bus_number;
  uint8_t device_address;
};

static void set_err(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;
  if (err == NULL || errlen == 0)
    return;
  va_start(ap, fmt);
  vsnprintf(err, errlen, fmt, ap);
  va_end(ap);
}

static void sleep_ms(unsigned int ms) { usleep(ms * 1000); }

static uint16_t checksum16(const uint8_t *frame) {
  uint16_t sum = 0;
  for (int i = 0; i < 126; i++)
    sum += frame[i];
  return sum;
}

static void build_frame(uint8_t *frame, uint8_t cmd, const uint8_t *payload,
                        size_t len) {
  memset(frame, 0, PETAIC_FRAME);
  frame[0] = (uint8_t)(len & 0xFF);
  frame[1] = (uint8_t)(len >> 8);
  frame[2] = cmd;
  if (payload != NULL && len > 0)
    memcpy(frame + 6, payload, len);
  uint16_t sum = checksum16(frame);
  frame[126] = (uint8_t)(sum & 0xFF);
  frame[127] = (uint8_t)(sum >> 8);
}

/* Bulk OUT is serialised: the cancel callback may run from another thread
 * while the worker is waiting for a bulk IN response.  Transfers on the two
 * endpoints are independent, so cancel does not have to wait for the capture
 * response. */
static int bulk_out_frame(petaic_dev *dev, uint8_t cmd, const uint8_t *payload,
                          size_t len, int timeout_ms) {
  uint8_t out[PETAIC_FRAME];
  int transferred = 0;
  int rc;

  build_frame(out, cmd, payload, len);
  pthread_mutex_lock(&dev->out_lock);
  rc = libusb_bulk_transfer(dev->h, PETAIC_EP_OUT, out, PETAIC_FRAME,
                            &transferred, timeout_ms);
  pthread_mutex_unlock(&dev->out_lock);
  plog("cmd 0x%02X bulk-out rc=%d len=%d", cmd, rc, transferred);
  return (rc == 0 && transferred == PETAIC_FRAME) ? 0 : -1;
}

static int bulk_in_frame(petaic_dev *dev, uint8_t *in, int timeout_ms) {
  int transferred = 0;
  int rc = libusb_bulk_transfer(dev->h, PETAIC_EP_IN, in, PETAIC_FRAME,
                                &transferred, timeout_ms);
  plog("bulk-in rc=%d len=%d", rc, transferred);
  return (rc == 0 && transferred == PETAIC_FRAME) ? 0 : -1;
}

static int transfer_timeout(petaic_dev *dev, uint8_t cmd,
                            const uint8_t *payload, size_t len,
                            petaic_reply *reply, char *err, size_t errlen,
                            int timeout_ms) {
  uint8_t in[PETAIC_FRAME];
  uint16_t want;

  if (len > PETAIC_MAX_PAYLOAD) {
    set_err(err, errlen, "payload too large (%zu)", len);
    return -1;
  }
  if (bulk_out_frame(dev, cmd, payload, len, timeout_ms) != 0) {
    set_err(err, errlen, "bulk out 0x%02X failed (timeout or short write)", cmd);
    return -1;
  }
  if (bulk_in_frame(dev, in, timeout_ms) != 0) {
    set_err(err, errlen, "bulk in 0x%02X failed (timeout or short read)", cmd);
    return -1;
  }

  if (reply != NULL) {
    memset(reply, 0, sizeof(*reply));
    reply->len = (uint16_t)(in[0] | (in[1] << 8));
    reply->cmd = in[2];
    reply->marker = in[3];
    reply->status = in[4];
    reply->prev = in[5];
    if (reply->len > 120)
      reply->len = 120;
    memcpy(reply->data, in + 6, reply->len);
  }

  want = (uint16_t)(in[126] | (in[127] << 8));
  if (want != checksum16(in)) {
    set_err(err, errlen, "reply checksum mismatch for 0x%02X", cmd);
    return -1;
  }
  if (in[2] != cmd) {
    set_err(err, errlen, "cmd echo mismatch: sent 0x%02X got 0x%02X", cmd,
            in[2]);
    return -1;
  }
  return 0;
}

static int transfer(petaic_dev *dev, uint8_t cmd, const uint8_t *payload,
                    size_t len, petaic_reply *reply, char *err,
                    size_t errlen) {
  return transfer_timeout(dev, cmd, payload, len, reply, err, errlen,
                          TIMEOUT_MS);
}

static int control_ready_timeout(petaic_dev *dev, int timeout_ms) {
  uint8_t buf[1] = {0};
  int rc = libusb_control_transfer(dev->h, 0xC0, PETAIC_CTRL_MOC_SETUP, 0, 0,
                                   buf, 1, timeout_ms);
  if (rc != 1)
    return -1;
  if (buf[0] != PETAIC_MOC_SETUP_MAGIC)
    return -2;
  return 0;
}

int petaic_handshake(petaic_dev *dev, int timeout_ms) {
  if (dev == NULL)
    return -1;
  int rc = control_ready_timeout(dev, timeout_ms);
  dev->handshake_done = (rc == 0);
  plog("MOC setup handshake (control 0xC0/0xC0) rc=%d", rc);
  return rc;
}

int petaic_fw_version(petaic_dev *dev, uint32_t *version, char *err,
                      size_t errlen) {
  uint8_t buf[4] = {0};
  int rc;
  uint32_t value = 0;

  if (version != NULL)
    *version = 0;
  /* The Windows FPGetFWVersion (sub_18000A6E4) first asks for 4 bytes and
   * falls back to 2 bytes for older firmware. */
  rc = libusb_control_transfer(dev->h, 0xC0, PETAIC_CTRL_FW_VERSION, 0, 0, buf,
                               sizeof(buf), INIT_TIMEOUT_MS);
  if (rc == 4) {
    value = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
            ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
  } else {
    rc = libusb_control_transfer(dev->h, 0xC0, PETAIC_CTRL_FW_VERSION, 0, 0,
                                 buf, 2, INIT_TIMEOUT_MS);
    if (rc != 2) {
      set_err(err, errlen, "control fw-version (0x1B) failed rc=%d (%s)", rc,
              libusb_error_name(rc));
      return -1;
    }
    value = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8);
  }
  if (version != NULL)
    *version = value;
  plog("control fw version = 0x%08X", value);
  return 0;
}

/* FPSetFwLog (sub_18000ABC8): control OUT 0x15 with the level, then a
 * control IN 0x15 read-back.  Failures are non-fatal. */
static void control_set_fw_log(petaic_dev *dev) {
  uint8_t out[4] = {0};
  uint8_t in[4] = {0};
  int rc;

  rc = libusb_control_transfer(dev->h, 0x40, PETAIC_CTRL_SET_FW_LOG, 0, 0, out,
                               sizeof(out), INIT_TIMEOUT_MS);
  plog("control set-fw-log out (0x15) rc=%d", rc);
  if (rc == (int)sizeof(out)) {
    rc = libusb_control_transfer(dev->h, 0xC0, PETAIC_CTRL_SET_FW_LOG, 0, 0, in,
                                 sizeof(in), INIT_TIMEOUT_MS);
    plog("control set-fw-log in (0x15) rc=%d", rc);
  }
}

static petaic_dev *alloc_dev(void) {
  petaic_dev *dev = calloc(1, sizeof(*dev));
  if (dev == NULL)
    return NULL;
  if (pthread_mutex_init(&dev->out_lock, NULL) != 0) {
    free(dev);
    return NULL;
  }
  return dev;
}

petaic_dev *petaic_open(char *err, size_t errlen) {
  petaic_dev *dev = alloc_dev();
  libusb_device *ldev = NULL;

  if (dev == NULL) {
    set_err(err, errlen, "out of memory");
    return NULL;
  }
  if (libusb_init(&dev->ctx) != 0) {
    set_err(err, errlen, "libusb_init failed");
    pthread_mutex_destroy(&dev->out_lock);
    free(dev);
    return NULL;
  }
  dev->h = libusb_open_device_with_vid_pid(dev->ctx, PETAIC_VID, PETAIC_PID);
  if (dev->h == NULL) {
    /* Distinguish "absent" from "present but not openable" (permissions or
     * another process holding the device). */
    libusb_device **list = NULL;
    ssize_t count = libusb_get_device_list(dev->ctx, &list);
    int present = 0;
    int open_rc = LIBUSB_ERROR_NO_DEVICE;

    for (ssize_t i = 0; i < count; i++) {
      struct libusb_device_descriptor d;
      if (libusb_get_device_descriptor(list[i], &d) != 0)
        continue;
      if (d.idVendor != PETAIC_VID || d.idProduct != PETAIC_PID)
        continue;
      present = 1;
      libusb_device_handle *probe = NULL;
      open_rc = libusb_open(list[i], &probe);
      if (probe != NULL)
        libusb_close(probe);
      break;
    }
    if (list != NULL)
      libusb_free_device_list(list, 1);

    if (present)
      set_err(err, errlen,
              "device %04x:%04x present but open failed: %s "
              "(stop fprintd or run as root)",
              PETAIC_VID, PETAIC_PID, libusb_error_name(open_rc));
    else
      set_err(err, errlen, "device %04x:%04x not found", PETAIC_VID,
              PETAIC_PID);

    libusb_exit(dev->ctx);
    pthread_mutex_destroy(&dev->out_lock);
    free(dev);
    return NULL;
  }

  if (libusb_claim_interface(dev->h, 0) != 0) {
    set_err(err, errlen, "cannot claim interface 0");
    libusb_close(dev->h);
    libusb_exit(dev->ctx);
    pthread_mutex_destroy(&dev->out_lock);
    free(dev);
    return NULL;
  }
  dev->interface_claimed = 1;

  ldev = libusb_get_device(dev->h);
  if (ldev != NULL) {
    dev->bus_number = libusb_get_bus_number(ldev);
    dev->device_address = libusb_get_device_address(ldev);
  }
  return dev;
}

void petaic_close(petaic_dev *dev) {
  if (dev == NULL)
    return;
  dev->abort_requested = 1;
  if (dev->interface_claimed && dev->h != NULL)
    libusb_release_interface(dev->h, 0);
  if (dev->h != NULL)
    libusb_close(dev->h);
  if (dev->ctx != NULL)
    libusb_exit(dev->ctx);
  pthread_mutex_destroy(&dev->out_lock);
  free(dev);
}

int petaic_device_changed(petaic_dev *dev) {
  libusb_device **list = NULL;
  ssize_t count;
  int changed = 1;

  if (dev == NULL || dev->ctx == NULL)
    return 1;
  count = libusb_get_device_list(dev->ctx, &list);
  if (count < 0)
    return 1;
  for (ssize_t i = 0; i < count; i++) {
    struct libusb_device_descriptor d;
    if (libusb_get_device_descriptor(list[i], &d) != 0)
      continue;
    if (d.idVendor != PETAIC_VID || d.idProduct != PETAIC_PID)
      continue;
    if (libusb_get_bus_number(list[i]) == dev->bus_number &&
        libusb_get_device_address(list[i]) == dev->device_address)
      changed = 0;
    else
      changed = 1;
    break;
  }
  libusb_free_device_list(list, 1);
  return changed;
}

int petaic_cancel_quick(petaic_dev *dev) {
  if (dev == NULL || dev->h == NULL)
    return -1;
  int rc = bulk_out_frame(dev, PETAIC_CMD_CANCEL, NULL, 0,
                          PETAIC_CANCEL_TIMEOUT_MS);
  /* CANCEL resets the firmware's command session; the next bulk command
   * must re-run the control handshake (Windows clears SubCmdSent here). */
  dev->handshake_done = 0;
  plog("cancel_quick rc=%d", rc);
  return rc;
}

int petaic_drain(petaic_dev *dev) {
  uint8_t in[PETAIC_FRAME];
  int frames = 0;

  if (dev == NULL || dev->h == NULL)
    return 0;
  while (frames < 4) {
    int transferred = 0;
    int rc = libusb_bulk_transfer(dev->h, PETAIC_EP_IN, in, sizeof(in),
                                  &transferred, PETAIC_DRAIN_TIMEOUT_MS);
    if (rc != 0 || transferred != PETAIC_FRAME)
      break;
    frames++;
    plog("drained stale frame cmd=0x%02X status=0x%02X", in[2], in[4]);
  }
  return frames;
}

int petaic_quiesce(petaic_dev *dev) {
  if (dev == NULL)
    return -1;
  /* A pending capture is stopped by the CANCEL command; do not reset the
   * port, that would leave the firmware blocked.  When the session is
   * already disarmed (a previous CANCEL was sent) the firmware NAKs bulk
   * commands, so skip the pointless CANCEL timeout and just re-arm. */
  if (dev->handshake_done) {
    petaic_cancel_quick(dev);
    sleep_ms(30);
  }
  petaic_drain(dev);
  /* Re-arm the MOC setup so a following DB_CLOSE (or retry) can be sent.
   * If the chip is wedged this is where it fails, which is fine: callers
   * either recover or close. */
  if (!dev->handshake_done)
    petaic_handshake(dev, INIT_TIMEOUT_MS);
  return 0;
}

int petaic_reset(petaic_dev *dev) {
  int rc;

  if (dev == NULL || dev->h == NULL)
    return -1;
  dev->handshake_done = 0;
  rc = libusb_reset_device(dev->h);
  plog("reset_device rc=%d", rc);
  if (rc == 0) {
    libusb_release_interface(dev->h, 0);
    if (libusb_claim_interface(dev->h, 0) != 0)
      plog("reset: re-claim failed");
  }
  return rc;
}

int petaic_recover(petaic_dev *dev, char *err, size_t errlen) {
  int rc;
  char tmp[128] = {0};

  if (dev == NULL || dev->h == NULL) {
    set_err(err, errlen, "device is not open");
    return -1;
  }

  dev->handshake_done = 0;
  plog("recover: clearing endpoint state");
  rc = libusb_clear_halt(dev->h, PETAIC_EP_OUT);
  plog("recover: clear_halt out rc=%d", rc);
  rc = libusb_clear_halt(dev->h, PETAIC_EP_IN);
  plog("recover: clear_halt in rc=%d", rc);
  petaic_drain(dev);

  /* CANCEL is the Windows driver's only way out of a pending capture and it
   * is sent before the (possibly impossible) MOC setup handshake. */
  plog("recover: sending CANCEL");
  petaic_cancel_quick(dev);
  sleep_ms(100);
  petaic_drain(dev);
  if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0) {
    plog("recover: handshake works after CANCEL");
    return 0;
  }

  /* IOCTL 0x440008 in the Windows driver -> PetaicResetSensor -> 0x20. */
  plog("recover: TRIGGER_SENSOR_RESET (0x20)");
  bulk_out_frame(dev, PETAIC_CMD_RESET_SENSOR, NULL, 0,
                 PETAIC_CANCEL_TIMEOUT_MS);
  sleep_ms(300);
  petaic_drain(dev);
  if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0) {
    plog("recover: handshake works after TRIGGER_SENSOR_RESET");
    return 0;
  }

  /* Command table entry; worth a try before the heavy USB reset. */
  plog("recover: MOC_PROCESS_END (0x0F)");
  bulk_out_frame(dev, PETAIC_CMD_MOC_PROCESS_END, NULL, 0,
                 PETAIC_CANCEL_TIMEOUT_MS);
  sleep_ms(120);
  petaic_drain(dev);
  if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0) {
    plog("recover: handshake works after MOC_PROCESS_END");
    return 0;
  }

  /* Last resort: USB port reset.  This is known not to clear a blocked
   * firmware, but it recovers a wedged USB pipe. */
  plog("recover: USB port reset");
  if (petaic_reset(dev) == 0) {
    sleep_ms(700);
    petaic_drain(dev);
    if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0) {
      plog("recover: handshake works after USB reset");
      return 0;
    }
  }

  petaic_fw_version(dev, NULL, tmp, sizeof(tmp));
  set_err(err, errlen,
          "fingerprint chip firmware is not responding (handshake failed, "
          "fw query: %s); it is blocked and may need a full power cycle",
          tmp[0] != '\0' ? tmp : "failed");
  return -1;
}

int petaic_ensure_ready(petaic_dev *dev, char *err, size_t errlen) {
  if (dev == NULL) {
    set_err(err, errlen, "device is not open");
    return -1;
  }
  /* Fast path: a session that was armed by init/open is still armed.  The
   * Windows transfer layer behaves the same way; the handshake is only
   * repeated after CANCEL or when the session is unknown. */
  if (dev->handshake_done)
    return 0;
  if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0)
    return 0;
  plog("ensure_ready: handshake failed, recovering");
  return petaic_recover(dev, err, errlen);
}

static int db_init_commands(petaic_dev *dev, char *err, size_t errlen) {
  petaic_reply reply;
  uint8_t reg[8];

  if (transfer(dev, PETAIC_CMD_GET_FW_VERSION, NULL, 0, &reply, err,
               errlen) != 0)
    return -1;

  /* WRITE_REGISTER(0xFF00002C, 0x00000303) */
  reg[0] = 0x2C;
  reg[1] = 0x00;
  reg[2] = 0x00;
  reg[3] = 0xFF;
  reg[4] = 0x03;
  reg[5] = 0x03;
  reg[6] = 0x00;
  reg[7] = 0x00;
  if (transfer(dev, PETAIC_CMD_WRITE_REGISTER, reg, sizeof(reg), &reply, err,
               errlen) != 0)
    return -1;

  if (transfer(dev, PETAIC_CMD_READ_REGISTER, reg, 4, &reply, err, errlen) != 0)
    return -1;

  if (transfer(dev, PETAIC_CMD_GET_SENSOR_INFO, NULL, 0, &reply, err,
               errlen) != 0)
    return -1;
  return 0;
}

int petaic_init(petaic_dev *dev, char *err, size_t errlen) {
  char first_err[256] = {0};
  uint32_t fw = 0;
  char fw_err[128] = {0};

  if (dev == NULL || dev->h == NULL) {
    set_err(err, errlen, "device is not open");
    return -1;
  }

  /* Drain replies left by a host that was killed mid-capture.  Then arm the
   * session (bulk commands are NAKed while it is disarmed), CANCEL any
   * orphaned firmware operation and re-arm again. */
  petaic_drain(dev);
  if (petaic_handshake(dev, INIT_TIMEOUT_MS) == 0) {
    petaic_cancel_quick(dev);
    sleep_ms(30);
    petaic_drain(dev);
  } else {
    plog("init: handshake failed, attempting command-level recovery");
    if (petaic_recover(dev, err, errlen) != 0)
      return -1;
  }

  /* FPGetFWVersion (control 0x1B) works independently of the MOC setup
   * state.  A 0x13A0 low word means the chip is in IAP mode: the Windows
   * driver would run a firmware update; we can only report it. */
  if (petaic_fw_version(dev, &fw, fw_err, sizeof(fw_err)) == 0) {
    if ((fw & 0xFFFF) == PETAIC_FW_IAP_MARKER) {
      set_err(err, errlen,
              "chip is in IAP/firmware-update mode (fw 0x%08X); finish the "
              "firmware update in Windows or power-cycle the device", fw);
      return -1;
    }
  } else {
    plog("init: control fw-version query failed (%s)", fw_err);
  }

  control_set_fw_log(dev);

  /* CANCEL above disarmed the MOC setup; re-arm before the bulk commands. */
  if (!dev->handshake_done &&
      petaic_handshake(dev, INIT_TIMEOUT_MS) != 0) {
    plog("init: re-arm failed, attempting command-level recovery");
    if (petaic_recover(dev, err, errlen) != 0)
      return -1;
  }

  if (db_init_commands(dev, first_err, sizeof(first_err)) != 0) {
    plog("init failed (%s); recovering and retrying once", first_err);
    if (petaic_recover(dev, err, errlen) != 0)
      return -1;
    if (db_init_commands(dev, err, errlen) != 0)
      return -1;
  }

  return 0;
}

int petaic_cancel(petaic_dev *dev) { return petaic_quiesce(dev); }

void petaic_request_abort(petaic_dev *dev) {
  if (dev != NULL)
    dev->abort_requested = 1;
}

void petaic_clear_abort(petaic_dev *dev) {
  if (dev != NULL)
    dev->abort_requested = 0;
}

int petaic_abort_requested(petaic_dev *dev) {
  return dev != NULL && dev->abort_requested != 0;
}

int petaic_db_open(petaic_dev *dev, char *err, size_t errlen) {
  uint8_t payload[36];
  static const uint8_t guid[16] = {DB_GUID_BYTES};
  petaic_reply reply;

  memset(payload, 0, sizeof(payload));
  memcpy(payload, guid, sizeof(guid));
  if (transfer(dev, PETAIC_CMD_DB_OPEN, payload, sizeof(payload), &reply, err,
               errlen) != 0)
    return -1;
  if (reply.status != PETAIC_ST_DB && reply.status != PETAIC_ST_OK) {
    set_err(err, errlen, "DB_OPEN status 0x%02X", reply.status);
    return -1;
  }
  return 0;
}

int petaic_db_close(petaic_dev *dev) {
  uint8_t payload[4] = {0xFF, 0x00, 0x00, 0x00};
  return transfer(dev, PETAIC_CMD_DB_CLOSE, payload, sizeof(payload), NULL,
                  NULL, 0);
}

int petaic_db_get_info(petaic_dev *dev, petaic_db_info *out) {
  petaic_reply reply;
  if (transfer(dev, PETAIC_CMD_DB_GET_SIZE, NULL, 0, &reply, NULL, 0) != 0)
    return -1;
  if (out != NULL && reply.len >= 16) {
    out->free_slots = (uint32_t)reply.data[0] | ((uint32_t)reply.data[1] << 8) |
                      ((uint32_t)reply.data[2] << 16) |
                      ((uint32_t)reply.data[3] << 24);
    out->used = (uint32_t)reply.data[8] | ((uint32_t)reply.data[9] << 8) |
                ((uint32_t)reply.data[10] << 16) |
                ((uint32_t)reply.data[11] << 24);
  }
  return 0;
}

int petaic_db_dump(petaic_dev *dev, uint32_t slot, uint8_t desc[84]) {
  uint8_t payload[4] = {(uint8_t)(slot & 0xFF), (uint8_t)((slot >> 8) & 0xFF),
                        (uint8_t)((slot >> 16) & 0xFF),
                        (uint8_t)((slot >> 24) & 0xFF)};
  petaic_reply reply;
  if (transfer(dev, PETAIC_CMD_DB_DUMP, payload, sizeof(payload), &reply, NULL,
               0) != 0)
    return -1;
  if (reply.status != PETAIC_ST_OK || reply.len < 84)
    return -1;
  memcpy(desc, reply.data, 84);
  return 0;
}

int petaic_db_delete(petaic_dev *dev, uint32_t slot, char *err, size_t errlen) {
  uint8_t desc[84];
  petaic_reply reply;

  if (petaic_db_dump(dev, slot, desc) != 0) {
    set_err(err, errlen, "slot %u is empty", slot);
    return -1;
  }
  /* The payload is the 80-byte descriptor body (same layout as COMMIT). */
  if (transfer(dev, PETAIC_CMD_DB_DELETE, desc + 4, 80, &reply, err, errlen) != 0)
    return -1;
  if (reply.status != PETAIC_ST_OK) {
    set_err(err, errlen, "DB_DELETE status 0x%02X", reply.status);
    return -1;
  }
  return 0;
}

static uint32_t desc_tail(const uint8_t desc[84]);

int petaic_db_delete_by_tail(petaic_dev *dev, uint32_t tail, char *err,
                             size_t errlen) {
  for (uint32_t slot = 0; slot < DB_SLOT_CAPACITY; slot++) {
    uint8_t desc[84];
    if (petaic_db_dump(dev, slot, desc) != 0)
      continue;
    if (desc_tail(desc) != tail)
      continue;
    if (petaic_db_delete(dev, slot, err, errlen) != 0)
      return -1;
    plog("delete: removed record tail 0x%08X from slot %u", tail, slot);
    return 0;
  }
  set_err(err, errlen, "no record with tail 0x%08X", tail);
  return -1;
}

/* Port of PetaicRunVerify's result decoder (two XOR passes). */
static void decrypt_result(const uint8_t *payload, uint8_t out[100]) {
  uint8_t key[16];
  int idx;

  key[0] = (uint8_t)(payload[7] + payload[0]);
  for (int i = 1; i < 16; i++)
    key[i] = (uint8_t)(((key[i - 1] ^ payload[i % 8]) - 121) & 0xFF);

  uint8_t tmp[100];
  memcpy(tmp, payload + 8, 100);
  idx = key[0] & 0xF;
  for (int j = 0; j < 100; j++) {
    tmp[j] ^= key[idx];
    idx = (idx - 1) & 0xF;
  }
  for (int j = 0; j < 100; j++)
    out[j] = tmp[j] ^ key[(15 - j) & 0xF];
}

int petaic_verify(petaic_dev *dev, petaic_match *out, char *err,
                  size_t errlen) {
  petaic_reply cap, res;
  uint8_t plain[100];

  if (petaic_abort_requested(dev)) {
    set_err(err, errlen, "operation aborted");
    return -1;
  }

  /* A previous cancelled/failed action clears the MOC setup state; re-arm
   * it before sending a capture (CANCEL semantics, see §2.2 in the plan). */
  if (!dev->handshake_done) {
    if (petaic_handshake(dev, INIT_TIMEOUT_MS) != 0) {
      if (petaic_recover(dev, err, errlen) != 0)
        return -1;
    }
  }

  if (transfer_timeout(dev, PETAIC_CMD_VERIFY_CAPTURE, NULL, 0, &cap, err,
                       errlen, CAPTURE_TIMEOUT_MS) != 0) {
    if (petaic_abort_requested(dev)) {
      petaic_quiesce(dev);
      set_err(err, errlen, "operation aborted");
      return -1;
    }
    /* Never leave the firmware waiting inside a capture. */
    petaic_quiesce(dev);
    set_err(err, errlen,
            "capture failed (%s); the device was quiesced with CANCEL",
            err != NULL ? err : "transfer error");
    return -1;
  }
  if (petaic_abort_requested(dev)) {
    petaic_quiesce(dev);
    set_err(err, errlen, "operation aborted");
    return -1;
  }
  if (cap.status != PETAIC_ST_OK) {
    petaic_quiesce(dev);
    if (cap.status == PETAIC_ST_CAPTURE_RETRY) {
      /* No usable finger: report a retryable error so libfprint/fprintd
       * restart the capture instead of treating the device as disconnected
       * (this is the "enroll-disconnected" case during the duplicate check). */
      set_err(err, errlen, "capture retry (status 0x%02X)", cap.status);
      return -2;
    }
    set_err(err, errlen, "capture status 0x%02X", cap.status);
    return -1;
  }

  if (transfer(dev, PETAIC_CMD_VERIFY_MATCH, NULL, 0, &res, err, errlen) != 0) {
    petaic_quiesce(dev);
    return -1;
  }
  if (res.len < 108) {
    petaic_quiesce(dev);
    set_err(err, errlen, "match reply too short (len %u)", res.len);
    return -1;
  }
  if (res.status == PETAIC_ST_TABLE_EMPTY) {
    /* MOC_EVENT_ENROLLED_TABLE_IS_EMPTY: no template on the chip.  This
     * happens with a freshly wiped/re-initialized chip and during the
     * duplicate check before the first enrollment; report a clean no-match. */
    plog("match: chip template table is empty");
    if (out != NULL) {
      out->matched = 0;
      out->slot = 0xFF;
      out->code = 0;
    }
    return 0;
  }
  if (res.status == PETAIC_ST_CAPTURE_RETRY) {
    /* Same retryable "bad image" condition as the capture command. */
    petaic_quiesce(dev);
    set_err(err, errlen, "match retry (status 0x%02X)", res.status);
    return -2;
  }
  if (res.status != PETAIC_ST_OK) {
    petaic_quiesce(dev);
    set_err(err, errlen, "match status 0x%02X len %u", res.status, res.len);
    return -1;
  }

  decrypt_result(res.data, plain);
  if (out != NULL) {
    memset(out, 0, sizeof(*out));
    out->matched = (plain[4] != 0) ? 1 : 0;
    out->code = (uint16_t)(plain[8] | (plain[9] << 8));
    out->slot = (uint8_t)(plain[8] & 0xFF);
    if (out->matched == 0) {
      out->slot = 0xFF;
      out->tail = 0;
    } else {
      /* Decrypted layout: +12 is the record body (descriptor[4..84]);
       * the stable tail is at body offset 76. */
      out->tail = (uint32_t)plain[12 + 76] |
                  ((uint32_t)plain[12 + 77] << 8) |
                  ((uint32_t)plain[12 + 78] << 16) |
                  ((uint32_t)plain[12 + 79] << 24);
    }
  }
  return 0;
}

static void quiesce_after_failure(petaic_dev *dev) {
  if (dev != NULL && !petaic_abort_requested(dev))
    petaic_quiesce(dev);
}

static uint32_t desc_tail(const uint8_t desc[84]) {
  return (uint32_t)desc[80] | ((uint32_t)desc[81] << 8) |
         ((uint32_t)desc[82] << 16) | ((uint32_t)desc[83] << 24);
}

/* Learn the slot assigned by COMMIT without a second capture: remember which
 * slots were occupied before the commit, then report the single slot that
 * became occupied afterwards.  The chip database compacts on delete, so the
 * slot is only valid until the next deletion; the tail is the stable key. */
static uint16_t occupied_slots(petaic_dev *dev) {
  uint16_t mask = 0;
  for (uint32_t slot = 0; slot < DB_SLOT_CAPACITY; slot++) {
    uint8_t desc[84];
    if (petaic_db_dump(dev, slot, desc) == 0)
      mask |= (uint16_t)(1u << slot);
  }
  return mask;
}

static int new_slot_since(petaic_dev *dev, uint16_t before) {
  uint16_t after = occupied_slots(dev);
  int found = -1;

  for (uint32_t slot = 0; slot < DB_SLOT_CAPACITY; slot++) {
    uint16_t bit = (uint16_t)(1u << slot);
    if ((after & bit) && !(before & bit)) {
      if (found >= 0)
        return -1; /* more than one change: don't guess */
      found = (int)slot;
    }
  }
  return found;
}

int petaic_enroll_slot(petaic_dev *dev, int goal, int max_swipes,
                       petaic_progress_fn progress, void *user,
                       int *assigned_slot, uint32_t *assigned_tail, char *err,
                       size_t errlen) {
  petaic_reply reply;
  uint8_t desc[84];
  uint8_t payload[80];
  int accepted = 0;
  int last_slot = -1;
  uint32_t tail;

  petaic_db_info info;
  if (petaic_db_get_info(dev, &info) != 0) {
    set_err(err, errlen, "cannot query database size");
    return -1;
  }

  /* Take the descriptor with the highest sequence field and bump it.  Using
   * the highest slot instead would repeat a tail whenever a record was
   * re-enrolled out of slot order. */
  uint32_t max_tail = 0;
  int have_record = 0;
  uint16_t occupied_before = 0;
  for (uint32_t slot = 0; slot < DB_SLOT_CAPACITY; slot++) {
    uint8_t candidate[84];
    if (petaic_db_dump(dev, slot, candidate) != 0)
      continue;
    occupied_before |= (uint16_t)(1u << slot);
    uint32_t candidate_tail = (uint32_t)candidate[80] |
                              ((uint32_t)candidate[81] << 8) |
                              ((uint32_t)candidate[82] << 16) |
                              ((uint32_t)candidate[83] << 24);
    if (!have_record || candidate_tail > max_tail) {
      memcpy(desc, candidate, sizeof(desc));
      max_tail = candidate_tail;
      have_record = 1;
      last_slot = (int)slot;
    }
  }
  if (!have_record) {
    /* First template in the database: use the recovered default record body;
     * the chip accepts it and assigns a slot from DB capacity. */
    plog("enroll: empty database, using the default record descriptor");
    memcpy(payload, default_record_body, sizeof(payload));
    tail = 1;
  } else {
    plog("enroll: descriptor from slot %d, max tail 0x%04X", last_slot,
         max_tail);
    memcpy(payload, desc + 4, 80);
    tail = max_tail + 1;
  }
  payload[76] = (uint8_t)(tail & 0xFF);
  payload[77] = (uint8_t)((tail >> 8) & 0xFF);
  payload[78] = (uint8_t)((tail >> 16) & 0xFF);
  payload[79] = (uint8_t)((tail >> 24) & 0xFF);

  if (goal <= 0)
    goal = ENROLL_GOAL_DEFAULT;

  if (!dev->handshake_done && petaic_handshake(dev, INIT_TIMEOUT_MS) != 0) {
    if (petaic_recover(dev, err, errlen) != 0)
      return -1;
  }

  if (transfer(dev, PETAIC_CMD_CREATE_ENROLL, NULL, 0, &reply, err, errlen) != 0) {
    quiesce_after_failure(dev);
    return -1;
  }
  if (reply.status != PETAIC_ST_OK) {
    set_err(err, errlen, "CREATE_ENROLLMENT status 0x%02X", reply.status);
    quiesce_after_failure(dev);
    return -1;
  }

  for (int swipe = 1; swipe <= max_swipes; swipe++) {
    petaic_reply cap, app;
    int new_acc;

    if (petaic_abort_requested(dev)) {
      petaic_quiesce(dev);
      set_err(err, errlen, "operation aborted");
      return -1;
    }

    if (transfer_timeout(dev, PETAIC_CMD_ENROLL_CAPTURE, NULL, 0, &cap, err,
                         errlen, CAPTURE_TIMEOUT_MS) != 0) {
      /* Capture aborted or timed out: stop the on-chip enrollment session so
       * the firmware is not left inside a capture. */
      petaic_quiesce(dev);
      if (petaic_abort_requested(dev))
        set_err(err, errlen, "operation aborted");
      return -1;
    }
    if (transfer(dev, PETAIC_CMD_ENROLL_APPLY, NULL, 0, &app, err, errlen) != 0) {
      quiesce_after_failure(dev);
      return -1;
    }

    new_acc = (app.len >= 8) ? app.data[7] : -1;
    if (new_acc > accepted)
      accepted = new_acc;
    if (progress != NULL)
      progress(swipe, accepted, user);
    if (accepted >= goal)
      break;
  }

  if (accepted < goal) {
    set_err(err, errlen, "only %d/%d accepted captures", accepted, goal);
    petaic_quiesce(dev);
    return -1;
  }

  if (transfer(dev, PETAIC_CMD_COMMIT_ENROLL, payload, sizeof(payload), &reply,
               err, errlen) != 0) {
    quiesce_after_failure(dev);
    return -1;
  }
  if (reply.status != PETAIC_ST_OK) {
    set_err(err, errlen, "COMMIT_ENROLLMENT status 0x%02X", reply.status);
    quiesce_after_failure(dev);
    return -1;
  }

  if (assigned_slot != NULL)
    *assigned_slot = new_slot_since(dev, occupied_before);
  if (assigned_tail != NULL) {
    *assigned_tail = tail;
    if (assigned_slot != NULL && *assigned_slot >= 0) {
      uint8_t stored[84];
      /* The firmware rewrites the slot-id field but keeps our tail; read it
       * back so the caller stores exactly what the chip persisted. */
      if (petaic_db_dump(dev, (uint32_t)*assigned_slot, stored) == 0)
        *assigned_tail = desc_tail(stored);
      plog("enroll: committed to slot %d, record tail 0x%08X",
           *assigned_slot, *assigned_tail);
    } else {
      plog("enroll: committed with tail 0x%08X (slot unknown)", *assigned_tail);
    }
  } else if (assigned_slot != NULL) {
    if (*assigned_slot < 0)
      plog("enroll: cannot determine the committed slot from occupied slots");
    else
      plog("enroll: committed to newly occupied slot %d (tail 0x%04X)",
           *assigned_slot, tail);
  }
  return 0;
}

int petaic_enroll(petaic_dev *dev, int goal, int max_swipes,
                  petaic_progress_fn progress, void *user, char *err,
                  size_t errlen) {
  return petaic_enroll_slot(dev, goal, max_swipes, progress, user, NULL, NULL,
                            err, errlen);
}
