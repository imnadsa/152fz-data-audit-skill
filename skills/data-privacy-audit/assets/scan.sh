#!/usr/bin/env bash
# ============================================================================
# Скан кода: внешние адреса, персональные данные в логах, следы секретов
# ============================================================================
#   ./scan.sh [путь к проекту]
#
# Только чтение. Ничего не отправляет наружу. Значения секретов не печатает.
# ============================================================================
set -uo pipefail
ROOT="${1:-.}"
INC=(--include="*.ts" --include="*.tsx" --include="*.js" --include="*.jsx"
     --include="*.py" --include="*.go" --include="*.rb" --include="*.php"
     --include="*.java" --include="*.kt" --include="*.cs" --include="*.sql"
     --include="*.yml" --include="*.yaml" --include="*.env.example")
EXC=(--exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist
     --exclude-dir=build --exclude-dir=vendor --exclude-dir=.next)

echo "=============================================="
echo " 1. ВНЕШНИЕ АДРЕСА (куда проект ходит)"
echo "=============================================="
grep -rhoE "https?://[a-zA-Z0-9._/-]+" "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null \
  | sed -E 's|(https?://[^/]+).*|\1|' | sort | uniq -c | sort -rn | head -40
echo
echo "Разберите каждый: что уходит, есть ли там персональные данные, где"
echo "находится получатель. Особое внимание — прокси и релеям."
echo

echo "=============================================="
echo " 2. ПЕРСОНАЛЬНЫЕ ДАННЫЕ В ЛОГАХ"
echo "=============================================="
grep -rnE "(console\.(log|error|warn)|logger\.|log\.|print\(|fmt\.Print)" "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null \
  | grep -iE "email|phone|passport|snils|fio|full_?name|customer|user\.(name|email|phone)" \
  | head -25
echo

echo "=============================================="
echo " 3. ОТПРАВКА ФАЙЛОВ И ТЕЛ ЗАПРОСОВ НАРУЖУ"
echo "=============================================="
grep -rnE "(fetch|axios|http\.(Post|Get)|requests\.(post|get)|HttpClient)" "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null \
  | grep -iE "body|file|blob|buffer|formdata|attachment|upload" | head -25
echo

echo "=============================================="
echo " 4. ФОНОВЫЕ ЗАДАЧИ БЕЗ ОЖИДАНИЯ (не выполнятся в serverless)"
echo "=============================================="
grep -rnE "(void [a-zA-Z_]+\(|\.then\([^)]*\)\s*;\s*$|waitUntil\()" "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null | head -15
echo

echo "=============================================="
echo " 5. СЛЕДЫ СЕКРЕТОВ В КОДЕ (значения не печатаются)"
echo "=============================================="
HITS=$(grep -rnE "(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}" \
       "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null | wc -l | tr -d ' ')
echo "подозрительных присваиваний: $HITS"
[ "$HITS" != "0" ] && echo "→ проверьте вручную: значение ключа не должно лежать в коде"
echo

echo "=============================================="
echo " 6. РЕГИОНЫ ОБЛАЧНЫХ СЕРВИСОВ"
echo "=============================================="
grep -rnoiE "(region|location|zone)\s*[:=]\s*['\"][a-z0-9-]+['\"]" "$ROOT" "${INC[@]}" "${EXC[@]}" 2>/dev/null \
  | sort -u | head -20
echo
echo "→ Сверьте с картой площадок провайдера: код региона показывает страну."
echo "  Данные граждан РФ должны первично храниться в российском регионе."
