import sqlparse


def tidy_sql(sql):
    return sqlparse.format(sql, reindent=True, keyword_case="upper", strip_comments=True).strip()
