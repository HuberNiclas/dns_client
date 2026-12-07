#define _POSIX_C_SOURCE 200112L

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>

#include "dns.h"
#include "dnsnsget.h"

#define DNS_PORT "53"
#define DNS_PACKET_MAX 4096
#define DNS_TYPE_NS 2
#define DNS_CLASS_IN 1
#define DNS_RESPONSE_FLAG 0x8000

static int encode_dns_name(unsigned char *packet, size_t capacity, size_t *offset, const char *hostname)
{
    const char *label = hostname;

    if (hostname == NULL || hostname[0] == '\0')
        return -1;

    while (*label != '\0')
    {
        const char *dot = strchr(label, '.');
        size_t len = dot ? (size_t)(dot - label) : strlen(label);

        if (len == 0 || len > 63)
            return -1;

        if (*offset + 1 + len >= capacity)
            return -1;

        packet[(*offset)++] = (unsigned char)len;
        memcpy(packet + *offset, label, len);
        *offset += len;

        if (dot == NULL)
            break;

        label = dot + 1;

        if (*label == '\0')
            break;
    }

    if (*offset >= capacity)
        return -1;

    packet[(*offset)++] = 0;
    return 0;
}

static void init_dns_header(uint16_t id, unsigned char *packet, size_t *packet_len)
{
    struct dnsheader header;

    header.transaction_id = htons(id);
    header.flags = htons(STANDARD_QUERY_FLAGS);
    header.question_count = htons(1);
    header.answer_rr_count = htons(0);
    header.nameserver_rr_count = htons(0);
    header.additional_rr_count = htons(0);

    memcpy(packet, &header, sizeof(header));
    *packet_len = sizeof(header);
}

static int generate_transaction_id(uint16_t *id)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) == -1)
    {
        perror("clock_gettime");
        return -1;
    }

    uint64_t id_bits = (uint64_t)now.tv_sec
        ^ ((uint64_t)now.tv_nsec << 32)
        ^ ((uint64_t)getpid() << 16);
    *id = (uint16_t)(id_bits ^ (id_bits >> 16) ^ (id_bits >> 32) ^ (id_bits >> 48));
    return 0;
}

static int build_dns_query(unsigned char *packet, size_t capacity, size_t *packet_len,
                           const char *hostname, uint16_t id)
{
    if (capacity < sizeof(struct dnsheader))
    {
        fprintf(stderr, "DNS packet too large.\n");
        return -1;
    }
    init_dns_header(id, packet, packet_len);

    if (encode_dns_name(packet, capacity, packet_len, hostname) != 0)
    {
        fprintf(stderr, "Invalid hostname.\n");
        return -1;
    }

    uint16_t qtype = htons(DNS_TYPE_NS);
    uint16_t qclass = htons(DNS_CLASS_IN);
    if (*packet_len + sizeof(qtype) + sizeof(qclass) > capacity)
    {
        fprintf(stderr, "DNS packet too large.\n");
        return -1;
    }

    memcpy(packet + *packet_len, &qtype, sizeof(qtype));
    *packet_len += sizeof(qtype);
    memcpy(packet + *packet_len, &qclass, sizeof(qclass));
    *packet_len += sizeof(qclass);
    return 0;
}

static ssize_t receive_dns_response(int sockfd, unsigned char *response, size_t capacity,
                                    uint16_t id)
{
    for (;;)
    {
        ssize_t response_len = recv(sockfd, response, capacity, 0);

        if (response_len == -1)
        {
            perror("recv");
            return -1;
        }

        if ((size_t)response_len < sizeof(struct dnsheader))
        {
            fprintf(stderr, "Ignoring short DNS packet.\n");
            continue;
        }

        struct dnsheader response_header;
        memcpy(&response_header, response, sizeof(response_header));
        uint16_t response_id = ntohs(response_header.transaction_id);

        if (response_id != id)
        {
            fprintf(stderr, "Ignoring DNS packet with transaction ID %u.\n", (unsigned int)response_id);
            continue;
        }

        uint16_t flags = ntohs(response_header.flags);
        if ((flags & DNS_RESPONSE_FLAG) == 0)
        {
            fprintf(stderr, "Ignoring packet that is not a DNS response.\n");
            continue;
        }

        return response_len;
    }
}

int dnsnsget(const char *hostname, const char *nameserver)
{
    unsigned char packet[DNS_PACKET_MAX] = {0};
    unsigned char response[DNS_PACKET_MAX];
    size_t packet_len = 0;
    uint16_t id;

    if (generate_transaction_id(&id) != 0)
        return EXIT_FAILURE;

    if (hostname == NULL || nameserver == NULL)
        return EXIT_FAILURE;

    struct addrinfo hints = {0};
    struct addrinfo *server = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    int result = getaddrinfo(nameserver, DNS_PORT, &hints, &server);
    if (result != 0)
    {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(result));
        return EXIT_FAILURE;
    }

    int sockfd = socket(server->ai_family, server->ai_socktype, server->ai_protocol);
    if (sockfd == -1)
    {
        perror("socket");
        freeaddrinfo(server);
        return EXIT_FAILURE;
    }

    /* A connected UDP socket accepts packets only from the nameserver. */
    if (connect(sockfd, server->ai_addr, server->ai_addrlen) == -1)
    {
        perror("connect");
        goto cleanup;
    }

    if (build_dns_query(packet, sizeof(packet), &packet_len, hostname, id) != 0)
        goto cleanup;

    ssize_t sent = send(sockfd, packet, packet_len, 0);
    if (sent == -1)
    {
        perror("send");
        goto cleanup;
    }
    if ((size_t)sent != packet_len)
    {
        fprintf(stderr, "Incomplete DNS query sent.\n");
        goto cleanup;
    }

    printf("DNS-NS-Anfrage: %s via %s\n", hostname, nameserver);
    ssize_t response_len = receive_dns_response(sockfd, response, sizeof(response), id);
    if (response_len == -1)
        goto cleanup;

    printf("DNS-Antwort (ID %u):\n", (unsigned int)id);

    print_dns_answers(response, (size_t)response_len);

    close(sockfd);
    freeaddrinfo(server);

    return EXIT_SUCCESS;

cleanup:
    close(sockfd);
    freeaddrinfo(server);
    return EXIT_FAILURE;
}
