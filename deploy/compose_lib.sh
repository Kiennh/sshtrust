#!/bin/sh
# compose_lib.sh (R6-02): hàm dùng chung cho các test tĩnh của deploy/docker-compose.prod.yml. Nguồn bằng `. compose_lib.sh`.
# Parser trong compose_tmpfs_test.sh và compose_prod_test.sh là awk đơn giản, KHÔNG phải YAML đầy đủ. Vì vậy mọi cú pháp
# YAML mà parser không hiểu hết (merge key, anchor, alias, extends, include) bị CẤM ở file prod: gặp là test ĐỎ, không đoán.
#
# compose_forbidden FILE: in các dòng (có số dòng) chứa cú pháp bị cấm, sau khi bỏ comment. Không in gì = sạch.
#  - merge key:        `<<:`
#  - anchor:           `&tên` ở vị trí giá trị (sau `:`, `- `, `[`, `{`, `,`)
#  - alias:            `*tên` ở vị trí giá trị (cùng vị trí như anchor)
#  - extends/include:  khóa `extends:` hoặc `include:` ở bất kỳ mức nào
compose_forbidden() {
  awk '
    {
      line = $0
      sub(/[ \t]+#.*$/, "", line)
      if (line ~ /^[ \t]*#/) next
    }
    line ~ /(^|[ \t{,\[-])<<[ \t]*:/ { print NR": "$0; next }
    line ~ /(:|,|\[|\{|-)[ \t]*[&*][A-Za-z0-9_-]/ { print NR": "$0; next }
    line ~ /^[ \t-]*(extends|include)[ \t]*:/ { print NR": "$0; next }
  ' "$1"
}
