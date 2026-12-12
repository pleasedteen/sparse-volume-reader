#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace vd {

// Streaming scan of an archive: feeds bytes in file order and reports, for
// each record, the image id and a view of its validated body. Payload data is
// never retained; only one record is buffered at a time. The body pointer is
// only valid for the duration of the callback, so a subclass that wants the
// descriptors must copy the fields it needs immediately.
class RecordScanner {
public:
    void feed(uint64_t off, const uint8_t* data, size_t len);
    // Call once after the last feed().
    void finish();

    uint64_t records() const { return records_; }
    uint64_t damaged_records() const { return damaged_; }
    // Bytes of the stream that could not be attributed to any record. When
    // non-zero, missing data for an arbitrary image cannot be ruled out and a
    // conforming reader must fail closed.
    bool unattributed_loss() const { return lost_ != 0; }
    uint64_t lost_bytes() const { return lost_; }
    const std::string& error() const { return error_; }

protected:
    // A structurally valid, CRC-checked record. `body` has body_len bytes;
    // `payload_abs` is the absolute archive offset of the first payload byte.
    virtual void on_record(uint64_t image_id, uint64_t image_size,
                           const uint8_t* body, uint64_t body_len,
                           uint64_t payload_abs) = 0;
    // A record belongs to `image_id` but fails an integrity or structural
    // check, or is truncated by end of file.
    virtual void on_damaged_record(uint64_t image_id) { (void)image_id; }
    virtual ~RecordScanner() = default;

private:
    void scan();
    bool tail_is_truncated();
    void resync_to_magic();
    void drop(size_t n);
    void compact();
    void parse_body(uint64_t image_id, const uint8_t* body, uint64_t body_len);

    std::vector<uint8_t> buf_;
    size_t head_ = 0;      // live window is buf_[head_ .. size)
    uint64_t base_ = 0;    // file offset of buf_[0]
    uint64_t fed_ = 0;
    bool aligned_ = true;  // head_ is a known record boundary
    uint64_t records_ = 0;
    uint64_t damaged_ = 0;
    uint64_t lost_ = 0;
    std::string error_;
};

}  // namespace vd
