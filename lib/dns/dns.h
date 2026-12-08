
typedef unsigned char  m_uchar;
typedef unsigned short m_int16_t;
typedef unsigned long  m_int32_t;

struct dnsheader {
    m_int16_t transaction_id;
    m_int16_t flags;
    m_int16_t question_count;
    m_int16_t answer_rr_count;
    m_int16_t nameserver_rr_count;
    m_int16_t additional_rr_count;
};

extern
struct dns_type_s {
    char *name;
    m_int16_t val;
    m_uchar *(*method)(m_uchar *, size_t, m_uchar *);
} dns_type [];

extern int find_dns_type (char *);

/* Use this for a standard query in the flags field: */
#define STANDARD_QUERY_FLAGS 0x0100

extern void print_dns_answers (m_uchar *, size_t);
