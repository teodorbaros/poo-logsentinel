#pragma once

#include <iostream>
#include <string>
#include <vector>
#include "IpRange.h"
#include "Ipv4Address.h"

class IpList {
private:
    static constexpr int kRangeColumn = 20;

    std::string name_;
    std::string filePath_;
    std::vector<IpRange> ranges_;
    std::vector<std::string> reasons_;

    void save(std::ostream& out) const;

public:
    IpList(const std::string& name, const std::string& filePath);

    bool add(const std::string& entry, const std::string& reason, std::ostream& out);
    bool remove(const std::string& entry, std::ostream& out);
    int load(std::ostream& out);

    int size() const { return static_cast<int>(ranges_.size()); }
    bool contains(const Ipv4Address& ip) const;
    bool containsRange(const IpRange& candidate) const;
    bool overlaps(const IpRange& candidate) const;
    std::vector<IpRange> rangesWithPrefix(int prefix) const;
    bool exportBlockScript(const std::string& path, std::ostream& out) const;

    friend std::ostream& operator<<(std::ostream& os, const IpList& list);
};
