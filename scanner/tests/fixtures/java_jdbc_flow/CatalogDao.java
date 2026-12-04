package catalog;
import javax.sql.DataSource;
import java.sql.Connection;
import org.springframework.stereotype.Repository;
@Repository
class CatalogDao {
    private final DataSource pool;
    CatalogDao(DataSource pool) { this.pool = pool; }
    public void fetch(String sort) throws Exception {
        try (Connection c = pool.getConnection()) {
            c.prepareStatement("SELECT title FROM catalog ORDER BY " + sort);
            var bound = c.prepareStatement("SELECT title FROM catalog WHERE title = ?");
            bound.setString(1, sort);
        }
    }
}
