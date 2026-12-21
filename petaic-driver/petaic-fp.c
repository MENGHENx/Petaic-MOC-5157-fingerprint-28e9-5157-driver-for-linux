/*
 * libfprint driver for the Petaic MOC-5157 fingerprint sensor (match-on-chip).
 *
 * The protocol core (petaic.c) was recovered from the Windows UMDF driver
 * (PetaicTouchFP.dll) and validated on hardware.  This file maps it onto the
 * libfprint 1.94 FpDevice API and implements the lifecycle that keeps the
 * firmware from being left blocked:
 *
 *  - open: bounded bring-up; on a failed handshake the command-level recovery
 *    sequence (CANCEL / TRIGGER_SENSOR_RESET / MOC_PROCESS_END) runs before a
 *    USB reset is even considered.
 *  - capture: waits for the finger inside a worker thread; cancellation and
 *    timeouts always send CANCEL (0x0C) so the firmware leaves capture mode.
 *  - close: abort the worker, CANCEL, DB_CLOSE, release.
 *  - suspend: abort a running action with CANCEL and report NOT_SUPPORTED so
 *    libfprint cancels it; resume re-initializes the chip if needed (the
 *    USB device may have been reset or re-enumerated while asleep).
 *
 * The core stays on libusb (it was validated on hardware); libfprint opens
 * the same USB device through GUsb for its own bookkeeping.  The two handles
 * do not conflict because only the core claims interface 0.
 *
 * FpPrint contents ("fpi-data"): GVariant "(u)" holding the record's stable
 * 32-bit tail.  The slot is intentionally not used: the on-chip database
 * compacts when a record is deleted, so slots move.  Legacy prints used the
 * volatile slot as "(y)" and are treated as stale.
 * Templates never leave the sensor, so prints are device-stored and raw.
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
#include <gio/gio.h>
#include <libfprint/fprint.h>
#include <stdio.h>

#include "fpi-device.h"
#include "fpi-print.h"

#include "petaic.h"

/* How long close() waits for a worker that ignored the CANCEL before it
 * detaches the handle (the worker then owns it and frees it on exit). */
#define CLOSE_WORKER_TIMEOUT_MS 5000

struct _FpDevicePetaic
{
  FpDevice parent_instance;
  petaic_dev *dev;
  petaic_dev *zombie_dev; /* detached while a worker still uses it */
  gchar *serial;
  GMutex lock;
  gint active_ops;
  gboolean aborting;
  gboolean need_reinit;
  guint close_poll_id;
  gint64 close_deadline;
};

G_DECLARE_FINAL_TYPE (FpDevicePetaic, fpi_device_petaic, FPI, DEVICE_PETAIC, FpDevice)
G_DEFINE_TYPE (FpDevicePetaic, fpi_device_petaic, FP_TYPE_DEVICE)

/* FpPrint fpi-data stores the record's stable 32-bit tail.  The chip DB
 * compacts on delete, so the slot is NOT a stable identity. */
#define PETAIC_VARIANT_TYPE G_VARIANT_TYPE ("(u)")
#define PETAIC_VARIANT_TYPE_LEGACY G_VARIANT_TYPE ("(y)")

static void
op_begin (FpDevicePetaic *self)
{
  g_mutex_lock (&self->lock);
  self->active_ops++;
  g_mutex_unlock (&self->lock);
}

static void
op_end (FpDevicePetaic *self)
{
  petaic_dev *zombie = NULL;

  g_mutex_lock (&self->lock);
  self->active_ops--;
  if (self->active_ops == 0)
    {
      /* The aborted operation is finished; make sure a later operation in
       * the same open session is not rejected by a stale flag. */
      self->aborting = FALSE;
      if (self->dev != NULL)
        petaic_clear_abort (self->dev);
      if (self->zombie_dev != NULL)
        {
          zombie = self->zombie_dev;
          self->zombie_dev = NULL;
        }
    }
  g_mutex_unlock (&self->lock);

  if (zombie != NULL)
    petaic_close (zombie);
}

static gboolean
op_aborting (FpDevicePetaic *self)
{
  gboolean aborting;

  g_mutex_lock (&self->lock);
  aborting = self->aborting;
  g_mutex_unlock (&self->lock);
  return aborting;
}

/* Abort a running action: mark it, then stop the firmware with the CANCEL
 * command.  The pending bulk-IN transfer observes the cancellation and
 * returns, so the worker exits without a USB port reset (resetting the port
 * leaves the firmware blocked and is exactly what wedges the device). */
static void
abort_action (FpDevicePetaic *self)
{
  petaic_dev *dev;

  g_mutex_lock (&self->lock);
  self->aborting = TRUE;
  dev = self->dev;
  if (dev != NULL)
    petaic_request_abort (dev);
  g_mutex_unlock (&self->lock);

  if (dev != NULL)
    petaic_cancel_quick (dev);
}

static void
clear_abort_state (FpDevicePetaic *self)
{
  g_mutex_lock (&self->lock);
  self->aborting = FALSE;
  if (self->dev != NULL)
    petaic_clear_abort (self->dev);
  g_mutex_unlock (&self->lock);
}

static petaic_dev *
driver_dev (FpDevicePetaic *self)
{
  petaic_dev *dev;

  g_mutex_lock (&self->lock);
  dev = self->dev;
  g_mutex_unlock (&self->lock);
  return dev;
}

/* Make sure the chip is initialized and the MOC setup handshake works.  If
 * the USB device was re-enumerated (resume / replug) the old handle is
 * replaced.  Returns the (possibly replaced) handle via *devp. */
static gboolean
ensure_ready (FpDevicePetaic *self, petaic_dev **devp, char *err,
              size_t errlen)
{
  petaic_dev *dev = *devp;

  if (dev == NULL)
    {
      /* Resume may have dropped the handle; recreate it on demand. */
      petaic_dev *fresh = petaic_open (err, errlen);

      if (fresh == NULL)
        {
          *devp = NULL;
          return FALSE;
        }
      if (petaic_init (fresh, err, errlen) != 0 ||
          petaic_db_open (fresh, err, errlen) != 0)
        {
          petaic_close (fresh);
          *devp = NULL;
          return FALSE;
        }
      g_mutex_lock (&self->lock);
      self->dev = fresh;
      g_mutex_unlock (&self->lock);
      *devp = fresh;
      return TRUE;
    }

  if (petaic_ensure_ready (dev, err, errlen) == 0)
    return TRUE;

  g_debug ("petaic: chip does not answer the MOC setup, checking the handle");
  if (petaic_device_changed (dev))
    {
      petaic_dev *fresh;

      g_debug ("petaic: USB device was re-enumerated, reopening");
      petaic_close (dev);
      dev = NULL;
      g_mutex_lock (&self->lock);
      self->dev = NULL;
      g_mutex_unlock (&self->lock);

      fresh = petaic_open (err, errlen);
      if (fresh == NULL)
        {
          *devp = NULL;
          return FALSE;
        }
      /* A re-enumerated device is back at its power-on state: run the full
       * bring-up sequence, not just the control handshake. */
      if (petaic_init (fresh, err, errlen) != 0 ||
          petaic_db_open (fresh, err, errlen) != 0)
        {
          petaic_close (fresh);
          g_mutex_lock (&self->lock);
          self->dev = NULL;
          g_mutex_unlock (&self->lock);
          *devp = NULL;
          return FALSE;
        }
      g_mutex_lock (&self->lock);
      self->dev = fresh;
      g_mutex_unlock (&self->lock);
      dev = fresh;
      *devp = dev;
      return TRUE;
    }

  /* ensure_ready() already ran the full recovery sequence for this handle;
   * the chip is wedged and only a re-enumeration or a power cycle would
   * help. */
  return FALSE;
}

static void
print_set_tail (FpPrint *print, guint32 tail)
{
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  g_object_set (print, "fpi-data", g_variant_new ("(u)", tail), NULL);
}

/* Returns FALSE for legacy prints that stored the (volatile) slot as "(y)". */
static gboolean
print_get_tail (FpPrint *print, guint32 *tail)
{
  g_autoptr(GVariant) data = NULL;
  guint32 value = 0;

  g_object_get (print, "fpi-data", &data, NULL);
  if (data == NULL || !g_variant_is_of_type (data, PETAIC_VARIANT_TYPE))
    return FALSE;

  g_variant_get (data, "(u)", &value);
  *tail = value;
  return TRUE;
}

static void
petaic_log (const char *message)
{
  g_debug ("petaic: %s", message);
}

static void
petaic_fp_probe (FpDevice *device)
{
  fpi_device_probe_complete (device, "petaic", "Petaic MOC-5157", NULL);
}

static void
petaic_fp_open (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  char err[256] = { 0 };

  petaic_set_log (petaic_log);
  g_mutex_lock (&self->lock);
  self->aborting = FALSE;
  self->need_reinit = FALSE;
  g_mutex_unlock (&self->lock);

  self->dev = petaic_open (err, sizeof (err));
  if (self->dev == NULL)
    {
      fpi_device_open_complete (device,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "%s", err));
      return;
    }

  if (petaic_init (self->dev, err, sizeof (err)) != 0)
    {
      petaic_close (self->dev);
      self->dev = NULL;
      fpi_device_open_complete (device,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "%s", err));
      return;
    }

  petaic_clear_abort (self->dev);

  if (petaic_db_open (self->dev, err, sizeof (err)) != 0)
    {
      g_debug ("petaic: DB open failed (%s), recovering", err);
      if (petaic_recover (self->dev, err, sizeof (err)) != 0 ||
          petaic_db_open (self->dev, err, sizeof (err)) != 0)
        {
          petaic_close (self->dev);
          self->dev = NULL;
          fpi_device_open_complete (device,
                                    fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                              "%s", err));
          return;
        }
    }

  g_free (self->serial);
  self->serial = g_strdup ("petaic-moc-5157");
  fpi_device_open_complete (device, NULL);
}

static void
petaic_close_finish (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  petaic_dev *dev;

  g_mutex_lock (&self->lock);
  dev = self->dev;
  self->dev = NULL;
  g_mutex_unlock (&self->lock);

  if (dev != NULL)
    {
      /* Quiesce the firmware, close its template database, then release the
       * interface.  Everything here is bounded: no INFINITE waits. */
      petaic_quiesce (dev);
      petaic_db_close (dev);
      petaic_close (dev);
    }
  g_clear_pointer (&self->serial, g_free);
  fpi_device_close_complete (device, NULL);
}

static gboolean
petaic_close_poll_cb (gpointer user_data)
{
  FpDevice *device = user_data;
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  gint active;
  gint64 now = g_get_monotonic_time ();

  g_mutex_lock (&self->lock);
  active = self->active_ops;
  g_mutex_unlock (&self->lock);

  if (active > 0 && now < self->close_deadline)
    return G_SOURCE_CONTINUE;

  self->close_poll_id = 0;

  if (active > 0)
    {
      /* The worker did not react to CANCEL within the deadline.  Detach the
       * handle instead of freeing it under the worker; op_end() closes it
       * when the worker finally returns. */
      g_mutex_lock (&self->lock);
      g_warning ("petaic: worker still running at close, detaching device");
      self->zombie_dev = self->dev;
      self->dev = NULL;
      g_mutex_unlock (&self->lock);
      g_clear_pointer (&self->serial, g_free);
      fpi_device_close_complete (device, NULL);
      return G_SOURCE_REMOVE;
    }

  petaic_close_finish (device);
  return G_SOURCE_REMOVE;
}

static void
petaic_fp_close (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  gint active;

  if (self->dev == NULL)
    {
      g_clear_pointer (&self->serial, g_free);
      fpi_device_close_complete (device, NULL);
      return;
    }

  g_mutex_lock (&self->lock);
  active = self->active_ops;
  g_mutex_unlock (&self->lock);

  if (active > 0)
    {
      /* Stop a running capture first; CANCEL (not a USB reset) is what makes
       * the firmware return from a capture.  When the device is idle there
       * is nothing to abort and a CANCEL would only disarm the session. */
      abort_action (self);
      g_mutex_lock (&self->lock);
      active = self->active_ops;
      g_mutex_unlock (&self->lock);
      g_debug ("petaic: close deferred, %d operation(s) still running", active);
      self->close_deadline = g_get_monotonic_time () + CLOSE_WORKER_TIMEOUT_MS * 1000;
      if (self->close_poll_id == 0)
        self->close_poll_id = g_timeout_add (20, petaic_close_poll_cb, device);
      return;
    }

  petaic_close_finish (device);
}

typedef struct
{
  FpDevice *device;
  gint accepted;
} EnrollProgressIdle;

static gboolean
enroll_progress_idle (gpointer data)
{
  EnrollProgressIdle *p = data;

  /* Progress updates are marshalled to the main loop; the enrollment may
   * already have completed by the time this idle runs. */
  if (fpi_device_get_current_action (p->device) == FPI_DEVICE_ACTION_ENROLL)
    fpi_device_enroll_progress (p->device, p->accepted, NULL, NULL);
  g_object_unref (p->device);
  g_free (p);
  return G_SOURCE_REMOVE;
}

static void
enroll_progress (int swipe, int accepted, gpointer user_data)
{
  FpDevice *device = user_data;
  EnrollProgressIdle *p;

  g_debug ("petaic: swipe %d, accepted %d", swipe, accepted);
  p = g_new0 (EnrollProgressIdle, 1);
  p->device = g_object_ref (device);
  p->accepted = accepted;
  g_idle_add (enroll_progress_idle, p);
}

typedef struct
{
  FpDevice *device;
  petaic_match match;
  gint slot;
  guint32 tail;
  gboolean have_slot;
  gboolean aborted;
  gchar *error;
} EnrollJob;

static void
enroll_worker (GTask *task, gpointer source, gpointer task_data,
               GCancellable *cancellable)
{
  FpDevice *device = source;
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  EnrollJob *job = task_data;
  petaic_dev *dev;
  char err[256] = { 0 };
  int slot = -1;
  uint32_t tail = 0;

  op_begin (self);
  dev = driver_dev (self);

  if (dev == NULL || op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }

  if (!ensure_ready (self, &dev, err, sizeof (err)))
    {
      job->error = g_strdup (err);
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }
  if (op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }

  if (petaic_enroll_slot (dev, 12, 40, enroll_progress, device, &slot, &tail,
                          err, sizeof (err)) != 0)
    {
      job->aborted = op_aborting (self);
      job->error = g_strdup (err);
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }

  /* If the chip does not store the committed tail, fall back to the old
   * behaviour: one verify capture reports the assigned slot. */
  if (slot < 0)
    {
      if (petaic_verify (dev, &job->match, err, sizeof (err)) != 0 ||
          !job->match.matched)
        {
          job->aborted = op_aborting (self);
          job->error = g_strdup (err[0] != '\0' ? err
                                                : "enrolled but could not confirm slot");
          op_end (self);
          g_task_return_int (task, -1);
          return;
        }
      slot = job->match.slot;
      tail = job->match.tail;
    }
  else if (slot >= 0 && tail == 0)
    {
      /* Fallback: read the tail from the newly occupied slot. */
      uint8_t desc[84];
      if (petaic_db_dump (dev, (uint32_t) slot, desc) == 0)
        tail = (uint32_t) desc[80] | ((uint32_t) desc[81] << 8) |
               ((uint32_t) desc[82] << 16) | ((uint32_t) desc[83] << 24);
    }

  op_end (self);
  job->slot = slot;
  job->tail = tail;
  job->have_slot = (slot >= 0 && tail != 0);
  g_task_return_int (task, slot);
}

static void
enroll_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *device = FP_DEVICE (source);
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  EnrollJob *job = user_data;
  FpPrint *print = NULL;

  g_task_propagate_int (G_TASK (res), NULL);

  clear_abort_state (self);

  if (job->aborted)
    {
      fpi_device_enroll_complete (device, NULL,
                                  g_error_new (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                               "enroll cancelled"));
      goto out;
    }
  if (!job->have_slot)
    {
      fpi_device_enroll_complete (device, NULL,
                                  fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                            "%s",
                                                            job->error ? job->error
                                                                       : "enrollment failed"));
      goto out;
    }

  fpi_device_get_enroll_data (device, &print);
  if (print == NULL)
    print = fp_print_new (device);
  print_set_tail (print, job->tail);
  g_object_set (print, "description", "Petaic MOC fingerprint", NULL);
  fpi_device_enroll_complete (device, g_object_ref (print), NULL);

out:
  g_object_unref (job->device);
  g_free (job->error);
  g_free (job);
}

static void
petaic_fp_enroll (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  EnrollJob *job;
  GTask *task;

  if (driver_dev (self) == NULL)
    {
      fpi_device_action_error (device,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                         "device not open"));
      return;
    }

  job = g_new0 (EnrollJob, 1);
  job->device = g_object_ref (device);
  task = g_task_new (device, NULL, enroll_done, job);
  g_task_set_task_data (task, job, NULL);
  g_task_run_in_thread (task, enroll_worker);
  g_object_unref (task);
}

typedef struct
{
  FpDevice *device;
  guint32 tail;
  gchar *error;
  gboolean aborted;
  gboolean retryable;
} VerifyJob;

static void
verify_worker (GTask *task, gpointer source, gpointer task_data,
               GCancellable *cancellable)
{
  FpDevice *device = source;
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  VerifyJob *job = task_data;
  petaic_dev *dev;
  petaic_match match;
  char err[256] = { 0 };

  g_debug ("petaic: verify start (record tail 0x%08X)", job->tail);
  op_begin (self);
  dev = driver_dev (self);

  if (dev == NULL || op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }

  if (!ensure_ready (self, &dev, err, sizeof (err)))
    {
      job->error = g_strdup (err);
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }
  if (op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -1);
      return;
    }

  {
    int rc = petaic_verify (dev, &match, err, sizeof (err));
    if (rc != 0)
      {
        g_debug ("petaic: verify failed (%d): %s", rc, err);
        job->aborted = op_aborting (self);
        job->retryable = (rc == -2);
        job->error = g_strdup (err);
        op_end (self);
        g_task_return_int (task, -1);
        return;
      }
  }

  op_end (self);
  g_debug ("petaic: verify done matched=%d slot=0x%02X tail=0x%08X",
           match.matched, match.slot, match.tail);
  g_task_return_int (task, (match.matched && match.tail == job->tail) ? 1 : 0);
}

static void
verify_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *device = FP_DEVICE (source);
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  VerifyJob *job = g_task_get_task_data (G_TASK (res));
  gint result = g_task_propagate_int (G_TASK (res), NULL);

  clear_abort_state (self);

  if (job->aborted)
    {
      fpi_device_verify_complete (device,
                                  g_error_new (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                               "verify cancelled"));
    }
  else if (job->retryable)
    {
      fpi_device_verify_report (device, FPI_MATCH_ERROR, NULL,
                                fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
      fpi_device_verify_complete (device, NULL);
    }
  else if (result < 0)
    {
      fpi_device_verify_report (device, FPI_MATCH_ERROR, NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "%s",
                                                          job->error ? job->error
                                                                     : "verify failed"));
      fpi_device_verify_complete (device, NULL);
    }
  else
    {
      fpi_device_verify_report (device,
                                result > 0 ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL,
                                NULL, NULL);
      fpi_device_verify_complete (device, NULL);
    }

  g_object_unref (job->device);
  g_free (job->error);
  g_free (job);
}

static void
petaic_fp_verify (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  FpPrint *enrolled = NULL;
  VerifyJob *job;
  GTask *task;
  guint32 tail = 0;

  if (driver_dev (self) == NULL)
    {
      fpi_device_action_error (device,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                         "device not open"));
      return;
    }

  fpi_device_get_verify_data (device, &enrolled);
  if (!print_get_tail (enrolled, &tail))
    {
      /* Legacy print stored a volatile slot and the chip DB may have
       * compacted since.  Report a clean no-match; fprintd's storage check
       * will then remove the stale print. */
      fpi_device_verify_report (device, FPI_MATCH_FAIL, NULL, NULL);
      fpi_device_verify_complete (device, NULL);
      return;
    }

  /* Run the blocking capture/match off the main loop so VerifyStart returns
   * immediately; cancellation sends CANCEL so the firmware is not stuck. */
  job = g_new0 (VerifyJob, 1);
  job->device = g_object_ref (device);
  job->tail = tail;
  task = g_task_new (device, NULL, verify_done, NULL);
  g_task_set_task_data (task, job, NULL);
  g_task_run_in_thread (task, verify_worker);
  g_object_unref (task);
}

typedef struct
{
  FpDevice *device;
  GPtrArray *templates;
  gchar *error;
  gboolean aborted;
  gboolean retryable;
} IdentifyJob;

static void
identify_worker (GTask *task, gpointer source, gpointer task_data,
                 GCancellable *cancellable)
{
  FpDevice *device = source;
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  IdentifyJob *job = g_task_get_task_data (task);
  petaic_dev *dev;
  petaic_match match;
  char err[256] = { 0 };

  op_begin (self);
  dev = driver_dev (self);
  if (dev == NULL || op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -2);
      return;
    }

  if (!ensure_ready (self, &dev, err, sizeof (err)))
    {
      job->error = g_strdup (err);
      op_end (self);
      g_task_return_int (task, -2);
      return;
    }
  if (op_aborting (self))
    {
      job->aborted = TRUE;
      op_end (self);
      g_task_return_int (task, -2);
      return;
    }

  {
    int rc = petaic_verify (dev, &match, err, sizeof (err));
    if (rc != 0)
      {
        job->aborted = op_aborting (self);
        job->retryable = (rc == -2);
        job->error = g_strdup (err);
        op_end (self);
        g_task_return_int (task, -2);
        return;
      }
  }

  op_end (self);
  g_task_return_int (task, match.matched ? (gint) match.tail : -1);
}

static void
identify_done (GObject *source, GAsyncResult *res, gpointer user_data)
{
  FpDevice *device = FP_DEVICE (source);
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  IdentifyJob *job = user_data;
  gint tail = g_task_propagate_int (G_TASK (res), NULL);
  FpPrint *found = NULL;

  clear_abort_state (self);

  if (job->aborted)
    {
      fpi_device_identify_complete (device,
                                    g_error_new (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                                 "identify cancelled"));
      goto out;
    }

  if (tail >= 0)
    {
      for (guint i = 0; i < job->templates->len; i++)
        {
          FpPrint *candidate = g_ptr_array_index (job->templates, i);
          guint32 candidate_tail = 0;

          if (print_get_tail (candidate, &candidate_tail) &&
              candidate_tail == (guint32) tail)
            {
              found = candidate;
              break;
            }
        }
    }

  if (job->retryable)
    fpi_device_identify_report (device, NULL, NULL,
                                fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
  else if (tail == -2)
    fpi_device_identify_report (device, NULL, NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "%s",
                                                          job->error ? job->error
                                                                     : "identify failed"));
  else
    fpi_device_identify_report (device, found, NULL, NULL);
  fpi_device_identify_complete (device, NULL);

out:
  g_object_unref (job->device);
  g_ptr_array_unref (job->templates);
  g_free (job->error);
  g_free (job);
}

static void
petaic_fp_identify (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  GPtrArray *templates = NULL;
  IdentifyJob *job;
  GTask *task;

  if (driver_dev (self) == NULL)
    {
      fpi_device_action_error (device,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                         "device not open"));
      return;
    }

  fpi_device_get_identify_data (device, &templates);

  job = g_new0 (IdentifyJob, 1);
  job->device = g_object_ref (device);
  job->templates = g_ptr_array_ref (templates);
  task = g_task_new (device, NULL, identify_done, job);
  /* identify_worker() reads the job through g_task_get_task_data(). */
  g_task_set_task_data (task, job, NULL);
  g_task_run_in_thread (task, identify_worker);
  g_object_unref (task);
}

static void
petaic_fp_delete (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  petaic_dev *dev = driver_dev (self);
  FpPrint *print = NULL;
  guint32 tail = 0;
  char err[256] = { 0 };

  if (dev == NULL)
    {
      fpi_device_action_error (device,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                         "device not open"));
      return;
    }

  fpi_device_get_delete_data (device, &print);
  if (!print_get_tail (print, &tail))
    {
      fpi_device_delete_complete (device,
                                  fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                            "print predates the stable-tail format; re-enroll this finger"));
      return;
    }

  if (!ensure_ready (self, &dev, err, sizeof (err)) ||
      petaic_db_delete_by_tail (dev, tail, err, sizeof (err)) != 0)
    {
      fpi_device_delete_complete (device,
                                  fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                            "%s", err));
      return;
    }

  fpi_device_delete_complete (device, NULL);
}

static void
petaic_fp_list (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  petaic_dev *dev = driver_dev (self);
  g_autoptr(GPtrArray) prints =
    g_ptr_array_new_with_free_func (g_object_unref);
  char err[256] = { 0 };

  if (dev == NULL)
    {
      fpi_device_action_error (device,
                               fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                         "device not open"));
      return;
    }

  if (!ensure_ready (self, &dev, err, sizeof (err)))
    {
      fpi_device_list_complete (device, NULL,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                          "%s", err));
      return;
    }

  for (guint slot = 0; slot < 10; slot++)
    {
      uint8_t desc[84];
      FpPrint *print;

      if (petaic_db_dump (dev, slot, desc) != 0)
        continue;

      print = fp_print_new (device);
      print_set_tail (print,
                      (guint32) desc[80] | ((guint32) desc[81] << 8) |
                      ((guint32) desc[82] << 16) | ((guint32) desc[83] << 24));
      g_object_set (print, "description", "Petaic MOC fingerprint", NULL);
      g_ptr_array_add (prints, print);
    }

  fpi_device_list_complete (device, g_steal_pointer (&prints), NULL);
}

static void
petaic_fp_cancel (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);

  /* cancel may arrive before the worker thread has started; set the flag so
   * the worker bails out immediately, and CANCEL the firmware so a pending
   * capture returns. */
  g_debug ("petaic: cancel requested");
  abort_action (self);
}

static void
petaic_fp_suspend (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  gboolean active;

  g_mutex_lock (&self->lock);
  active = self->active_ops > 0;
  g_mutex_unlock (&self->lock);

  g_debug ("petaic: suspend (active=%d)", active);

  if (active)
    {
      /* A capture must not cross a system sleep: stop the firmware with
       * CANCEL and let libfprint cancel the action.  Reporting success here
       * would promise an operation that no longer exists after resume. */
      abort_action (self);
      self->need_reinit = TRUE;
      fpi_device_suspend_complete (device,
                                   fpi_device_error_new_msg (FP_DEVICE_ERROR_NOT_SUPPORTED,
                                                             "suspend cancels the running fingerprint action"));
    }
  else
    {
      /* Nothing is running.  Keep the device claimed but remember that the
       * chip may have lost its state while asleep; resume re-initializes. */
      self->need_reinit = TRUE;
      fpi_device_suspend_complete (device, NULL);
    }
}

static void
petaic_fp_resume (FpDevice *device)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (device);
  petaic_dev *dev;
  gboolean active;
  char err[256] = { 0 };

  g_mutex_lock (&self->lock);
  active = self->active_ops > 0;
  dev = self->dev;
  g_mutex_unlock (&self->lock);

  g_debug ("petaic: resume (active=%d, need_reinit=%d)", active,
           self->need_reinit);

  if (active || dev == NULL || !self->need_reinit)
    {
      self->need_reinit = FALSE;
      fpi_device_resume_complete (device, NULL);
      return;
    }

  /* The USB device may have been reset (or re-enumerated) while the system
   * was asleep.  Re-initialize the chip; this is bounded and only runs after
   * a suspend. */
  if (petaic_device_changed (dev))
    {
      g_debug ("petaic: USB device re-enumerated across resume, reopening");
      petaic_close (dev);
      g_mutex_lock (&self->lock);
      self->dev = NULL;
      g_mutex_unlock (&self->lock);
      dev = petaic_open (err, sizeof (err));
      g_mutex_lock (&self->lock);
      self->dev = dev;
      g_mutex_unlock (&self->lock);
    }

  if (dev != NULL &&
      petaic_init (dev, err, sizeof (err)) == 0 &&
      petaic_db_open (dev, err, sizeof (err)) == 0)
    {
      self->need_reinit = FALSE;
      fpi_device_resume_complete (device, NULL);
      return;
    }

  /* Drop the handle: the chip did not come back to a usable state, so the
   * next action's ensure_ready() will reopen and fully re-initialize it. */
  if (dev != NULL)
    petaic_close (dev);
  g_mutex_lock (&self->lock);
  self->dev = NULL;
  g_mutex_unlock (&self->lock);
  self->need_reinit = FALSE;
  fpi_device_resume_complete (device,
                              fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                        "%s",
                                                        err[0] != '\0'
                                                          ? err
                                                          : "device did not come back after resume"));
}

static void
fpi_device_petaic_init (FpDevicePetaic *self)
{
  g_mutex_init (&self->lock);
}

static void
fpi_device_petaic_finalize (GObject *object)
{
  FpDevicePetaic *self = FPI_DEVICE_PETAIC (object);

  if (self->close_poll_id != 0)
    {
      g_source_remove (self->close_poll_id);
      self->close_poll_id = 0;
    }
  if (self->dev != NULL)
    {
      petaic_close (self->dev);
      self->dev = NULL;
    }
  if (self->zombie_dev != NULL)
    petaic_close (self->zombie_dev);
  g_clear_pointer (&self->serial, g_free);
  g_mutex_clear (&self->lock);
  G_OBJECT_CLASS (fpi_device_petaic_parent_class)->finalize (object);
}

static void
fpi_device_petaic_class_init (FpDevicePetaicClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = "petaic";
  dev_class->full_name = "Petaic MOC-5157 fingerprint sensor";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = 12;
  dev_class->temp_hot_seconds = -1;

  static const FpIdEntry id_table[] = {
    { .vid = PETAIC_VID, .pid = PETAIC_PID },
    { .vid = 0, .pid = 0 },
  };
  dev_class->id_table = id_table;

  dev_class->probe = petaic_fp_probe;
  dev_class->open = petaic_fp_open;
  dev_class->close = petaic_fp_close;
  dev_class->enroll = petaic_fp_enroll;
  dev_class->verify = petaic_fp_verify;
  dev_class->identify = petaic_fp_identify;
  dev_class->delete = petaic_fp_delete;
  dev_class->list = petaic_fp_list;
  dev_class->cancel = petaic_fp_cancel;
  dev_class->suspend = petaic_fp_suspend;
  dev_class->resume = petaic_fp_resume;

  fpi_device_class_auto_initialize_features (dev_class);

  G_OBJECT_CLASS (klass)->finalize = fpi_device_petaic_finalize;
}
