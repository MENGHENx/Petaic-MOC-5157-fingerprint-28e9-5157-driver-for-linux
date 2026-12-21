/* Small CLI around the Petaic protocol core: list / verify / enroll / delete.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void progress(int swipe, int accepted, void *user) {
  (void)user;
  printf("  swipe %2d: accepted %d\n", swipe, accepted);
  fflush(stdout);
  printf("  place finger, press Enter... ");
  fflush(stdout);
  (void)getchar();
}

static int cmd_reset(petaic_dev *dev) {
  char err[256] = {0};

  printf("resetting USB device...\n");
  petaic_reset(dev);
  if (petaic_init(dev, err, sizeof(err)) != 0) {
    printf("re-init after reset failed: %s\n", err);
    return 1;
  }
  printf("device re-initialised (handshake ok)\n");
  return 0;
}

static int cmd_list(petaic_dev *dev) {
  uint8_t desc[84];
  petaic_db_info info;

  if (petaic_db_open(dev, NULL, 0) != 0) {
    printf("DB_OPEN failed\n");
    return 1;
  }
  if (petaic_db_get_info(dev, &info) != 0) {
    printf("DB_GET_SIZE failed\n");
    return 1;
  }
  printf("free slots %u, used %u\n", info.free_slots, info.used);
  for (uint32_t slot = 0; slot < 10; slot++) {
    if (petaic_db_dump(dev, slot, desc) != 0)
      continue;
    uint32_t id = (uint32_t)desc[0] | ((uint32_t)desc[1] << 8) |
                  ((uint32_t)desc[2] << 16) | ((uint32_t)desc[3] << 24);
    uint32_t tail = (uint32_t)desc[80] | ((uint32_t)desc[81] << 8) |
                    ((uint32_t)desc[82] << 16) | ((uint32_t)desc[83] << 24);
    printf("  slot %u: id=0x%04X tail=0x%04X\n", slot, id, tail);
  }
  petaic_db_close(dev);
  return 0;
}

static int cmd_verify(petaic_dev *dev) {
  petaic_match m;
  char err[256] = {0};

  if (petaic_verify(dev, &m, err, sizeof(err)) != 0) {
    printf("verify failed: %s\n", err);
    return 1;
  }
  printf("matched=%u slot=0x%02X code=0x%04X\n", m.matched, m.slot, m.code);
  return 0;
}

static int cmd_enroll(petaic_dev *dev, int goal, int max_swipes) {
  char err[256] = {0};

  if (petaic_db_open(dev, err, sizeof(err)) != 0) {
    printf("DB_OPEN failed: %s\n", err);
    return 1;
  }
  printf("enrollment: goal %d accepted, max %d swipes\n", goal, max_swipes);
  if (petaic_enroll(dev, goal, max_swipes, progress, NULL, err, sizeof(err)) != 0) {
    printf("enroll failed: %s\n", err);
    petaic_db_close(dev);
    return 1;
  }
  printf("enrolled.\n");
  petaic_db_close(dev);
  return 0;
}

static int cmd_delete(petaic_dev *dev, uint32_t slot) {
  char err[256] = {0};

  if (petaic_db_open(dev, err, sizeof(err)) != 0) {
    printf("DB_OPEN failed: %s\n", err);
    return 1;
  }
  if (petaic_db_delete(dev, slot, err, sizeof(err)) != 0) {
    printf("delete failed: %s\n", err);
    petaic_db_close(dev);
    return 1;
  }
  printf("deleted slot %u.\n", slot);
  petaic_db_close(dev);
  return 0;
}

static void usage(void) {
  printf("usage: petaic-cli <list|verify|enroll|delete|reset> [args]\n"
         "  list                 show DB usage and records\n"
         "  verify               capture and match (press finger)\n"
         "  enroll [goal] [max]  create an enrollment (default 12 / 25)\n"
         "  delete SLOT          delete a record\n"
         "  reset                USB port reset + re-init (recover a stuck device)\n");
}

int main(int argc, char **argv) {
  petaic_dev *dev;
  char err[256] = {0};
  int rc;

  if (argc < 2) {
    usage();
    return 2;
  }
  dev = petaic_open(err, sizeof(err));
  if (dev == NULL) {
    fprintf(stderr, "open failed: %s\n", err);
    return 1;
  }
  /* `reset` must work even when init fails (that is its whole purpose). */
  if (strcmp(argv[1], "reset") == 0) {
    rc = cmd_reset(dev);
    petaic_close(dev);
    return rc;
  }

  if (petaic_init(dev, err, sizeof(err)) != 0) {
    fprintf(stderr, "init failed: %s\n", err);
    petaic_close(dev);
    return 1;
  }

  if (0)
    rc = 0;
  else if (strcmp(argv[1], "list") == 0)
    rc = cmd_list(dev);
  else if (strcmp(argv[1], "verify") == 0)
    rc = cmd_verify(dev);
  else if (strcmp(argv[1], "enroll") == 0) {
    int goal = (argc > 2) ? atoi(argv[2]) : 12;
    int max_swipes = (argc > 3) ? atoi(argv[3]) : 25;
    rc = cmd_enroll(dev, goal, max_swipes);
  } else if (strcmp(argv[1], "delete") == 0 && argc > 2)
    rc = cmd_delete(dev, (uint32_t)strtoul(argv[2], NULL, 0));
  else {
    usage();
    rc = 2;
  }

  petaic_close(dev);
  return rc;
}
