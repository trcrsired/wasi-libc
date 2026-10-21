// SPDX-License-Identifier: BSD-2-Clause
//
// WASI preview1 has no syscall to enumerate the host's network interfaces,
// so musl's netlink-based getifaddrs() cannot work. This file implements
// getifaddrs()/freeifaddrs() on top of the ifaddrs_get() extension exported
// by "wasi_snapshot_preview1" when the runtime grants the process network
// access (WAVM implements it from the host's getifaddrs(3)).
//
// ifaddrs_get() returns a snapshot of the interfaces as a sequence of
// 4-byte aligned, little-endian records; see the extension's comment in
// WAVM for the exact layout. Calling it with a null buffer fills in the
// snapshot's size, and a non-null buffer that is too small returns ENOSPC
// with the new size, so the enumeration here is a size query followed by a
// fill, retried if an interface appeared in between.

#include <ifaddrs.h>

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <wasi/api.h>

#ifdef __wasm64__
#define WASI_EXT_NAME(name) name "_wasm64"
#else
#define WASI_EXT_NAME(name) name
#endif

#define WASI_EXT_IMPORT(name)                                                   \
	__attribute__((__import_module__("wasi_snapshot_preview1"),                 \
				   __import_name__(WASI_EXT_NAME(name))))

WASI_EXT_IMPORT("ifaddrs_get")
extern __wasi_errno_t __wasiext_ifaddrs_get(uint8_t *buffer,
											size_t buffer_length,
											size_t *out_needed);

// Wire format of one record in the snapshot.
#define IFADDRS_RECORD_HEADER_SIZE 44
#define IFADDRS_WIRE_FAMILY_IPV4 1
#define IFADDRS_WIRE_FAMILY_IPV6 2

static uint16_t read_u16_le(const uint8_t *bytes) {
	return (uint16_t)(bytes[0] | ((uint16_t)bytes[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *bytes) {
	return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
		   ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static struct sockaddr *make_sockaddr(const uint8_t *address_bytes,
									  uint8_t address_length) {
	if (address_length == 4) {
		struct sockaddr_in *ipv4_address = calloc(1, sizeof(*ipv4_address));
		if (ipv4_address == NULL) {
			return NULL;
		}
		ipv4_address->sin_family = AF_INET;
		memcpy(&ipv4_address->sin_addr, address_bytes, 4);
		return (struct sockaddr *)ipv4_address;
	}
	if (address_length == 16) {
		struct sockaddr_in6 *ipv6_address = calloc(1, sizeof(*ipv6_address));
		if (ipv6_address == NULL) {
			return NULL;
		}
		ipv6_address->sin6_family = AF_INET6;
		memcpy(&ipv6_address->sin6_addr, address_bytes, 16);
		return (struct sockaddr *)ipv6_address;
	}
	return NULL;
}

// Walks the snapshot, verifying it stayed within bounds, and reports the
// record at *offset. Returns 0 on success, -1 on a malformed snapshot.
static int read_record(const uint8_t *snapshot, size_t snapshot_size,
					   size_t offset, struct ifaddrs *out_record,
					   char **out_name, struct sockaddr **out_address,
					   struct sockaddr **out_netmask, uint32_t *out_next) {
	if (offset > snapshot_size ||
		snapshot_size - offset < IFADDRS_RECORD_HEADER_SIZE) {
		return -1;
	}

	const uint8_t *record = snapshot + offset;
	uint16_t family = read_u16_le(record + 4);
	uint16_t flags = read_u16_le(record + 6);
	uint8_t address_length = record[8];
	uint8_t netmask_length = record[9];
	uint16_t name_length = read_u16_le(record + 10);

	if ((family != IFADDRS_WIRE_FAMILY_IPV4 &&
		 family != IFADDRS_WIRE_FAMILY_IPV6) ||
		(family == IFADDRS_WIRE_FAMILY_IPV4 && address_length != 4) ||
		(family == IFADDRS_WIRE_FAMILY_IPV6 && address_length != 16) ||
		(netmask_length != 0 && netmask_length != 4 &&
		 netmask_length != 16) ||
		name_length == 0 ||
		snapshot_size - offset - IFADDRS_RECORD_HEADER_SIZE < name_length) {
		return -1;
	}

	const char *name = (const char *)(record + IFADDRS_RECORD_HEADER_SIZE);
	if (name[name_length - 1] != 0) {
		return -1;
	}

	char *name_copy = malloc(name_length);
	if (name_copy == NULL) {
		return -1;
	}
	memcpy(name_copy, name, name_length);

	struct sockaddr *address = make_sockaddr(record + 12, address_length);
	struct sockaddr *netmask = NULL;
	if (address == NULL) {
		free(name_copy);
		return -1;
	}
	if (netmask_length != 0) {
		netmask = make_sockaddr(record + 28, netmask_length);
		if (netmask == NULL) {
			free(name_copy);
			free(address);
			return -1;
		}
	}

	out_record->ifa_next = NULL;
	out_record->ifa_name = name_copy;
	out_record->ifa_flags = flags;
	out_record->ifa_addr = address;
	out_record->ifa_netmask = netmask;
	out_record->ifa_ifu.ifu_broadaddr = NULL;
	out_record->ifa_data = NULL;

	*out_name = name_copy;
	*out_address = address;
	*out_netmask = netmask;
	*out_next = read_u32_le(record + 0);
	return 0;
}

void freeifaddrs(struct ifaddrs *ifaddrs_list) {
	while (ifaddrs_list != NULL) {
		struct ifaddrs *next = ifaddrs_list->ifa_next;
		free(ifaddrs_list->ifa_name);
		free(ifaddrs_list->ifa_addr);
		free(ifaddrs_list->ifa_netmask);
		free(ifaddrs_list);
		ifaddrs_list = next;
	}
}

int getifaddrs(struct ifaddrs **out_ifaddrs) {
	if (out_ifaddrs == NULL) {
		errno = EINVAL;
		return -1;
	}
	*out_ifaddrs = NULL;

	size_t snapshot_size = 0;
	__wasi_errno_t error = __wasiext_ifaddrs_get(NULL, 0, &snapshot_size);
	if (error != 0) {
		errno = error;
		return -1;
	}

	uint8_t *snapshot = NULL;
	for (int attempt = 0; attempt < 3; ++attempt) {
		uint8_t *buffer = NULL;
		if (snapshot_size != 0) {
			buffer = malloc(snapshot_size);
			if (buffer == NULL) {
				errno = ENOMEM;
				return -1;
			}
		}
		error = __wasiext_ifaddrs_get(buffer, snapshot_size, &snapshot_size);
		if (error == 0) {
			snapshot = buffer;
			break;
		}
		free(buffer);
		if (error != ENOSPC) {
			errno = error;
			return -1;
		}
		// An interface appeared between the size query and the fill; retry
		// with the new size.
	}
	if (error != 0) {
		errno = EAGAIN;
		return -1;
	}

	struct ifaddrs *head = NULL;
	struct ifaddrs *tail = NULL;
	size_t offset = 0;
	while (snapshot_size != 0) {
		struct ifaddrs record;
		char *name;
		struct sockaddr *address;
		struct sockaddr *netmask;
		uint32_t next;
		if (read_record(snapshot, snapshot_size, offset, &record, &name,
						&address, &netmask, &next) != 0) {
			free(snapshot);
			freeifaddrs(head);
			errno = EIO;
			return -1;
		}

		struct ifaddrs *node = malloc(sizeof(*node));
		if (node == NULL) {
			free(name);
			free(address);
			free(netmask);
			free(snapshot);
			freeifaddrs(head);
			errno = ENOMEM;
			return -1;
		}
		*node = record;
		if (tail == NULL) {
			head = node;
		} else {
			tail->ifa_next = node;
		}
		tail = node;

		if (next == 0) {
			break;
		}
		if (next <= offset) {
			free(snapshot);
			freeifaddrs(head);
			errno = EIO;
			return -1;
		}
		offset = next;
	}

	free(snapshot);
	*out_ifaddrs = head;
	return 0;
}
