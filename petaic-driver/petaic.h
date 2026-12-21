/* Petaic MOC-5157 fingerprint sensor - protocol core (libusb, no libfprint).
 *
 * The command/lifecycle model mirrors the Windows UMDF driver
 * (PetaicTouchFP.dll); the address of every fact is documented in
 * linux-suspend-exit-plan.md.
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
#ifndef PETAIC_H
#define PETAIC_H

#include <stddef.h>
#include <stdint.h>

#define PETAIC_VID 0x28e9
#define PETAIC_PID 0x5157

#define PETAIC_EP_OUT 0x01
#define PETAIC_EP_IN 0x81
#define PETAIC_FRAME 128
#define PETAIC_MAX_PAYLOAD 120

/* MOC_SUB_CMD values (recovered from PetaicTouchFP.dll, see commands.csv) */
enum petaic_cmd {
  PETAIC_CMD_CANCEL = 0x0C,
  PETAIC_CMD_MOC_PROCESS_END = 0x0F,
  PETAIC_CMD_GET_FW_VERSION = 0x10,
  PETAIC_CMD_GET_SENSOR_INFO = 0x11,
  PETAIC_CMD_RESET_SENSOR = 0x20,
  PETAIC_CMD_WRITE_REGISTER = 0x21,
  PETAIC_CMD_READ_REGISTER = 0x22,
  PETAIC_CMD_DETECT = 0x30,
  PETAIC_CMD_VERIFY_CAPTURE = 0xC0,
  PETAIC_CMD_VERIFY_MATCH = 0xC1,
  PETAIC_CMD_CREATE_ENROLL = 0xC2,
  PETAIC_CMD_COMMIT_ENROLL = 0xC3,
  PETAIC_CMD_ENROLL_CAPTURE = 0xC4,
  PETAIC_CMD_ENROLL_APPLY = 0xC5,
  PETAIC_CMD_DB_GET_SIZE = 0xD5,
  PETAIC_CMD_DB_DUMP = 0xD9,
  PETAIC_CMD_DB_OPEN = 0xDB,
  PETAIC_CMD_DB_CLOSE = 0xDC,
  PETAIC_CMD_DB_DELETE = 0xDF,
};

/* Reply statuses observed on hardware. */
enum petaic_status {
  PETAIC_ST_OK = 0x01,
  PETAIC_ST_EMPTY = 0x26,
  PETAIC_ST_DB = 0x28,
  /* Capture command reports this when the sensor did not get a usable
   * finger (the Windows driver just retries the capture).  The Windows
   * event table calls it MOC_EVENT_ALGO_IMAGE_NOT_QUALIFIED. */
  PETAIC_ST_CAPTURE_RETRY = 0xA0,
  /* Match command on an empty on-chip table: MOC_EVENT_ENROLLED_TABLE_IS_EMPTY.
   * This is a normal "no match" condition, not a device error. */
  PETAIC_ST_TABLE_EMPTY = 0x10,
  PETAIC_ST_REJECT = 0xA9,
};

/* Vendor control requests used during bring-up.  The Windows driver reads
 * the firmware version through bRequest 0x1B and sets the firmware log level
 * through bRequest 0x15 (FPGetFWVersion / FPSetFwLog); neither is a normal
 * bulk MOC command. */
#define PETAIC_CTRL_MOC_SETUP 0xC0 /* IN, 1 byte, expect 0x5C */
#define PETAIC_CTRL_FW_VERSION 0x1B
#define PETAIC_CTRL_SET_FW_LOG 0x15
#define PETAIC_MOC_SETUP_MAGIC 0x5C
/* IAP (in-application programming) firmware marker returned by 0x1B. */
#define PETAIC_FW_IAP_MARKER 0x13A0

/* Default budgets.  Keep petaic_init() well below fprintd's 25 s D-Bus
 * timeout; capture waits until the finger arrives and is cancelled through
 * the CANCEL command, never through a USB reset. */
#define PETAIC_CMD_TIMEOUT_MS 3000
#define PETAIC_CTRL_TIMEOUT_MS 1500
#define PETAIC_CANCEL_TIMEOUT_MS 700
#define PETAIC_DRAIN_TIMEOUT_MS 80
#define PETAIC_CAPTURE_TIMEOUT_MS 120000

typedef struct petaic_dev petaic_dev;

typedef struct {
  uint16_t len;
  uint8_t cmd;
  uint8_t marker;  /* always 0x05 */
  uint8_t status;  /* this command */
  uint8_t prev;    /* previous command */
  uint8_t data[PETAIC_MAX_PAYLOAD];
} petaic_reply;

typedef struct {
  uint8_t matched; /* 0/1 */
  uint8_t slot;    /* current DB slot of the matched record (volatile!) */
  uint16_t code;   /* matched<<8 | slot */
  /* Stable record identity.  The chip database is compacting: deleting a
   * record shifts the slots of all later records, but the 32-bit tail field
   * stays with the record.  Prints must be keyed by tail, never by slot. */
  uint32_t tail;
} petaic_match;

typedef struct {
  uint32_t free_slots; /* DB_GET_SIZE field 1 */
  uint32_t used;       /* DB_GET_SIZE field 3 */
} petaic_db_info;

typedef void (*petaic_log_fn)(const char *message);
void petaic_set_log(petaic_log_fn fn);

petaic_dev *petaic_open(char *err, size_t errlen);
void petaic_close(petaic_dev *dev);

/* True if the currently enumerated 28e9:5157 is no longer the device this
 * handle was opened on (re-enumeration after resume / replug). */
int petaic_device_changed(petaic_dev *dev);

/* MOC setup control handshake: returns 0 if the chip answers 0x5C. */
int petaic_handshake(petaic_dev *dev, int timeout_ms);

/* Read the firmware version through vendor control request 0x1B.
 * Returns 0 on success and fills *version (0 on failure). */
int petaic_fw_version(petaic_dev *dev, uint32_t *version, char *err,
                      size_t errlen);

/* Best-effort unstick sequence.  Sends CANCEL before any control handshake
 * (a firmware blocked inside a capture still services CANCEL), then
 * TRIGGER_SENSOR_RESET (0x20, exposed by the Windows driver as IOCTL
 * 0x440008 / OnReset), then MOC_PROCESS_END (0x0F), then a USB port reset.
 * Ends with a successful handshake when the chip recovered. */
int petaic_recover(petaic_dev *dev, char *err, size_t errlen);

/* Quick poll used at the start of an interactive action: cheap handshake and
 * recover when needed. */
int petaic_ensure_ready(petaic_dev *dev, char *err, size_t errlen);

/* Full bring-up: drain stale frames, quiesce with CANCEL, MOC_SETUP
 * handshake, firmware-version check (IAP detection), FPSetFwLog, then
 * 0x10 / 0x21 / 0x22 / 0x11. */
int petaic_init(petaic_dev *dev, char *err, size_t errlen);

/* Send a CANCEL frame on the bulk-OUT endpoint and do not wait for the
 * reply.  Safe to call from another thread while a capture is pending: the
 * pending bulk-IN transfer will observe the cancellation and return. */
int petaic_cancel_quick(petaic_dev *dev);

/* Discard stale bulk-IN frames (a killed host can leave a completed reply in
 * the endpoint queue). Returns the number of frames discarded. */
int petaic_drain(petaic_dev *dev);

/* send CANCEL, wait for it to be processed, drain stale replies.  Called
 * before close/suspend and after a failed/aborted command. */
int petaic_quiesce(petaic_dev *dev);

/* USB port reset: aborts pending transfers and re-claims the interface. */
int petaic_reset(petaic_dev *dev);

int petaic_cancel(petaic_dev *dev);

/* Cooperative abort for blocking capture transfers: the flag is checked by
 * the verify/enroll loops, and petaic_cancel_quick() is sent from the cancel
 * callback so the firmware is not left blocked. */
void petaic_request_abort(petaic_dev *dev);
void petaic_clear_abort(petaic_dev *dev);
int petaic_abort_requested(petaic_dev *dev);

int petaic_db_open(petaic_dev *dev, char *err, size_t errlen);
int petaic_db_close(petaic_dev *dev);
int petaic_db_get_info(petaic_dev *dev, petaic_db_info *out);
int petaic_db_dump(petaic_dev *dev, uint32_t slot, uint8_t desc[84]);
int petaic_db_delete(petaic_dev *dev, uint32_t slot, char *err, size_t errlen);

/* Delete the record with the given stable tail (searches the current slots,
 * so it survives DB compaction). */
int petaic_db_delete_by_tail(petaic_dev *dev, uint32_t tail, char *err,
                             size_t errlen);

/* capture + match; fills out on success */
int petaic_verify(petaic_dev *dev, petaic_match *out, char *err, size_t errlen);

/* create an enrollment; progress(swipe, accepted, user) may be NULL */
typedef void (*petaic_progress_fn)(int swipe, int accepted, void *user);
int petaic_enroll(petaic_dev *dev, int goal, int max_swipes,
                  petaic_progress_fn progress, void *user,
                  char *err, size_t errlen);

/* Same as petaic_enroll(), but also reports the slot the chip assigned to the
 * new record (found by matching the record tail that was committed).  When
 * *assigned_slot is -1 after a successful return, the caller can fall back to
 * a verify capture to learn the slot. */
int petaic_enroll_slot(petaic_dev *dev, int goal, int max_swipes,
                       petaic_progress_fn progress, void *user,
                       int *assigned_slot, uint32_t *assigned_tail,
                       char *err, size_t errlen);

#endif /* PETAIC_H */
